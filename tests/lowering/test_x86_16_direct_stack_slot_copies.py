"""Tests for the typed read of materialized stack slot copies and the write inventory's instruction classes.

Layer: Tests (Lowering contracts and the direct stack write inventory).
Responsibility: pin the closed read of the direct stack move records into slot
copies, and the instruction classes (execution barriers, branch targets, proven
reads) the decoded-instruction inventory publishes for a consumer's proof.
"""

from __future__ import annotations

from types import SimpleNamespace

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.real_mode_linear_contracts import (
    DirectStackMoveSourceKind8616,
    DirectStackSlotCopy8616,
    DirectStackWriteInventory8616,
    DirectStackWriteSite8616,
    read_direct_stack_slot_copies_8616,
)
from inertia.lowering.real_mode_linear_global_facts import _direct_stack_write_inventory_8616


class _BytesMemory:
    """Smallest loader memory that serves one image window."""

    def __init__(self, base: int, data: bytes) -> None:
        self.base = base
        self.data = data

    def load(self, addr: int, size: int) -> bytes:
        start = int(addr) - self.base
        return self.data[start : start + int(size)]


# push bp; mov bp, sp; sub sp, 2; mov al, [bp+4]; mov [bp-1], al; mov al, [bp+6];
# mov [bp-2], al; mov al, [bp-1]; cbw; mov dl, [bp-2]; mov dh, 0; cmp ax, dx; jge +5;
# mov ax, 1; jmp +2; xor ax, ax; jmp 0; mov sp, bp; pop bp; ret
_SC_LT_UC = bytes.fromhex("558bec83ec028a46048846ff8a46068846fe8a46ff988a56feb6003bc27d05b80100eb0233c0eb008be55dc3")


def _slot_copy_record(
    dst: int = -1, width: int = 1, source: int = 4, ins: int = 0x227B
) -> tuple[tuple[str, object], ...]:
    return (
        ("dst_offset", dst),
        ("width", width),
        ("source_kind", "stack_slot"),
        ("source_offset", source),
        ("ins_addr", ins),
    )


def _inventory(code: bytes, base: int = 0x1000) -> DirectStackWriteInventory8616:
    project = SimpleNamespace(
        arch=Arch86_16(),
        loader=SimpleNamespace(memory=_BytesMemory(base, code)),
    )
    function = SimpleNamespace(addr=base, size=len(code), name="entry")
    return _direct_stack_write_inventory_8616(project, function)


def test_reader_returns_the_slot_copies_with_a_closed_count() -> None:
    evidence = (
        _slot_copy_record(),
        _slot_copy_record(-2, 1, 6, 0x2281),
        (
            ("dst_offset", -4),
            ("width", 2),
            ("source_kind", DirectStackMoveSourceKind8616.IMMEDIATE),
            ("source_value", 7),
            ("ins_addr", 0x2290),
        ),
        (
            ("dst_offset", -6),
            ("width", 2),
            ("source_kind", "STACK_SLOTX"),
            ("source_offset", 8),
            ("ins_addr", 0x2291),
        ),
        "not a record",
    )

    read = read_direct_stack_slot_copies_8616(evidence)

    assert read.copies == (
        DirectStackSlotCopy8616(-1, 1, 4, None, False, 0x227B),
        DirectStackSlotCopy8616(-2, 1, 6, None, False, 0x2281),
    )
    assert (read.raw_record_count, read.other_source_kind_count, read.refused_record_count) == (5, 1, 2)
    assert read.raw_record_count == len(read.copies) + read.other_source_kind_count + read.refused_record_count


def test_reader_deduplicates_repeated_records_and_accepts_the_enum_name_or_value() -> None:
    named = _slot_copy_record(-2, 1, 6, 0x2281)
    named = (*named[:2], ("source_kind", "STACK_SLOT"), *named[3:])

    read = read_direct_stack_slot_copies_8616((_slot_copy_record(), _slot_copy_record(), named))

    assert read.copies == (
        DirectStackSlotCopy8616(-1, 1, 4, None, False, 0x227B),
        DirectStackSlotCopy8616(-2, 1, 6, None, False, 0x2281),
    )
    assert (read.raw_record_count, read.other_source_kind_count, read.refused_record_count) == (3, 0, 0)


def test_reader_keeps_a_narrowed_or_sign_extended_source_visible() -> None:
    record = (*_slot_copy_record(-4, 2, 6, 8864), ("source_access_width", 1), ("source_sign_extend", True))

    read = read_direct_stack_slot_copies_8616((record,))

    assert read.copies == (DirectStackSlotCopy8616(-4, 2, 6, 1, True, 0x22A0),)
    assert read.refused_record_count == 0


def test_reader_refuses_a_slot_copy_whose_numbers_are_not_integers() -> None:
    text_offset = (*_slot_copy_record()[:3], ("source_offset", "4"), ("ins_addr", 0x227B))
    missing_address = _slot_copy_record()[:4]
    missing_kind = _slot_copy_record()[:2] + _slot_copy_record()[3:]

    for record in (text_offset, missing_address, missing_kind, (*_slot_copy_record(), ("extra", 1, 2))):
        read = read_direct_stack_slot_copies_8616((record,))

        assert read.copies == ()
        assert read.raw_record_count == read.refused_record_count == 1


def test_reader_accepts_nothing_from_a_non_sequence() -> None:
    read = read_direct_stack_slot_copies_8616(None)

    assert read.copies == ()
    assert (read.raw_record_count, read.other_source_kind_count, read.refused_record_count) == (0, 0, 0)


def test_inventory_classes_the_decoded_run_of_a_frame_slot_copy() -> None:
    inventory = _inventory(_SC_LT_UC)

    assert inventory.write_sites == (
        DirectStackWriteSite8616(-1, 1, 0x1009),
        DirectStackWriteSite8616(-2, 1, 0x100F),
    )
    assert tuple((site.dst_offset, site.ins_addr) for site in inventory.read_sites) == (
        (4, 0x1006),
        (6, 0x100C),
        (-1, 0x1012),
        (-2, 0x1016),
    )
    assert inventory.failure_count == len(inventory.unknown_write_sites) == 4
    # push bp, jge, the two jmp forms, pop bp and ret end a straight-line run.
    assert inventory.execution_barrier_addrs == frozenset({0x1000, 0x101D, 0x1022, 0x1026, 0x102A, 0x102B})
    assert inventory.branch_target_addrs == frozenset({0x1024, 0x1026, 0x1028})
    assert inventory.unresolved_branch_addrs == frozenset()
    assert inventory.instruction_classes_complete is True


def test_inventory_counts_string_and_stack_forms_as_execution_barriers() -> None:
    # rep movsb; stosb; enter 0, 0; leave
    inventory = _inventory(bytes.fromhex("f3a4aac8000000c9"))

    assert inventory.execution_barrier_addrs == frozenset({0x1000, 0x1002, 0x1003, 0x1007})
    assert inventory.branch_target_addrs == frozenset()
    assert inventory.unresolved_branch_addrs == frozenset()


def test_inventory_reports_an_indirect_branch_as_unresolved() -> None:
    # jmp bx; call ax
    inventory = _inventory(bytes.fromhex("ffe3ffd0"))

    assert inventory.unresolved_branch_addrs == frozenset({0x1000, 0x1002})
    assert inventory.branch_target_addrs == frozenset()


def test_inventory_of_an_older_producer_carries_no_instruction_classes() -> None:
    inventory = DirectStackWriteInventory8616(frozenset({0x1000}), (), (), 1, 1, 0, 0, 0)

    assert inventory.instruction_classes_complete is False
    assert inventory.read_sites == ()
    assert inventory.execution_barrier_addrs == frozenset()
    assert inventory.branch_target_addrs == frozenset()
    assert inventory.unresolved_branch_addrs == frozenset()
