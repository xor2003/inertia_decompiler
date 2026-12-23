"""Machine-uninitialized BP-relative stack reads of an IR function artifact."""

from __future__ import annotations

from inertia.ir.core import (
    AddressStatus,
    IRAddress,
    IRBlock,
    IRInstr,
    MemSpace,
    SegmentOrigin,
)
from inertia.ir.function_artifact import IRFunctionArtifact
from inertia.ir.machine_uninitialized_stack_reads import (
    MachineUninitializedStackReadsStats8616,
    collect_machine_uninitialized_stack_reads_8616,
    empty_machine_uninitialized_stack_reads_8616,
)


def _frame(
    offset: int,
    size: int = 1,
    *,
    base: tuple[str, ...] = ("bp",),
    status: AddressStatus = AddressStatus.STABLE,
    space: MemSpace = MemSpace.SS,
) -> IRAddress:
    return IRAddress(
        space=space,
        base=base,
        offset=offset,
        size=size,
        status=status,
        segment_origin=SegmentOrigin.PROVEN,
        expr=("segmented_linear", "ss", base[0] if base else ""),
    )


def _load(addr: int, offset: int, size: int = 1, **kwargs) -> IRInstr:
    return IRInstr(op="LOAD", dst=None, args=(_frame(offset, size, **kwargs),), size=size, addr=addr)


def _store(addr: int, offset: int, size: int = 1, **kwargs) -> IRInstr:
    return IRInstr(op="STORE", dst=None, args=(_frame(offset, size, **kwargs), None), size=size, addr=addr)


def _artifact(blocks: list[IRBlock]) -> IRFunctionArtifact:
    return IRFunctionArtifact(function_addr=blocks[0].addr, blocks=tuple(blocks))


def test_straight_line_read_before_the_first_store_is_machine_uninitialized() -> None:
    """A frame word read before any store to it is read uninitialized, until the store."""
    artifact = _artifact(
        [
            IRBlock(
                addr=0x1000,
                instrs=(
                    _load(0x1000, -14, 2),
                    _load(0x1010, -14, 2),
                    _store(0x1020, -14, 2),
                    _load(0x1030, -14, 2),
                ),
                successor_addrs=(),
            )
        ]
    )

    reads = collect_machine_uninitialized_stack_reads_8616(artifact)

    assert reads.complete
    assert reads.function_addr == 0x1000
    assert reads.block_addrs == (0x1000,)
    assert reads.stats == MachineUninitializedStackReadsStats8616(4, 4, 4, 4, 0)
    assert reads.reads_uninitialized_before_8616(0x1000, 0x1000, (-14, -13))
    assert reads.reads_uninitialized_before_8616(0x1000, 0x101F, (-14, -13))
    assert not reads.reads_uninitialized_before_8616(0x1000, 0x1020, (-14, -13))
    assert not reads.reads_uninitialized_before_8616(0x1000, 0x1030, (-14, -13))
    assert not reads.reads_uninitialized_before_8616(0x1000, 0x1000, (-14, -12))
    assert not reads.reads_uninitialized_before_8616(0x2000, 0x1000, (-14,))


def test_read_after_a_store_on_only_one_path_is_machine_uninitialized() -> None:
    """A byte stored on one branch only is not assigned at the join."""
    artifact = _artifact(
        [
            IRBlock(addr=0x1000, instrs=(), successor_addrs=(0x1010, 0x1020)),
            IRBlock(addr=0x1010, instrs=(_store(0x1010, -14),), successor_addrs=(0x1030,)),
            IRBlock(addr=0x1020, instrs=(), successor_addrs=(0x1030,)),
            IRBlock(addr=0x1030, instrs=(_load(0x1030, -14),), successor_addrs=()),
        ]
    )

    reads = collect_machine_uninitialized_stack_reads_8616(artifact)

    assert reads.complete
    assert reads.block_addrs == (0x1000, 0x1010, 0x1020, 0x1030)
    assert reads.reads_uninitialized_before_8616(0x1030, 0x1030, (-14,))


def test_read_after_a_store_on_every_path_is_not_reported() -> None:
    """A byte stored on both branches is assigned at the join."""
    artifact = _artifact(
        [
            IRBlock(addr=0x1000, instrs=(), successor_addrs=(0x1010, 0x1020)),
            IRBlock(addr=0x1010, instrs=(_store(0x1010, -14),), successor_addrs=(0x1030,)),
            IRBlock(addr=0x1020, instrs=(_store(0x1020, -14),), successor_addrs=(0x1030,)),
            IRBlock(addr=0x1030, instrs=(_load(0x1030, -14),), successor_addrs=()),
        ]
    )

    reads = collect_machine_uninitialized_stack_reads_8616(artifact)

    assert reads.complete
    assert not reads.reads_uninitialized_before_8616(0x1030, 0x1030, (-14,))


def test_a_byte_stored_before_a_block_boundary_stays_assigned_with_many_frame_bytes() -> None:
    """The assigned set of a block entry covers every frame byte, however many the function has.

    The compiled owner once evaluated that set in a machine integer: from 32
    frame bytes on it lost the bytes an earlier block stored, and a read of
    one of them was reported as machine-uninitialized.
    """
    artifact = _artifact(
        [
            IRBlock(
                addr=0x1000,
                instrs=(*(_store(0x1000 + index, -2 - index) for index in range(40)), _store(0x1040, -1)),
                successor_addrs=(0x1100,),
            ),
            IRBlock(
                addr=0x1100,
                instrs=tuple(_load(0x1100 + index, -1 - index) for index in range(41)),
                successor_addrs=(),
            ),
        ]
    )

    reads = collect_machine_uninitialized_stack_reads_8616(artifact)

    assert reads.complete and reads.stats == MachineUninitializedStackReadsStats8616(82, 82, 82, 82, 0)
    for index in range(41):
        assert not reads.reads_uninitialized_before_8616(0x1100, 0x1100 + index, (-1 - index,)), index


def test_loop_body_store_does_not_hide_the_first_iteration_read() -> None:
    """A store inside the loop body is not on every path to the loop head."""
    artifact = _artifact(
        [
            IRBlock(addr=0x1000, instrs=(), successor_addrs=(0x1010,)),
            IRBlock(addr=0x1010, instrs=(_load(0x1010, -14),), successor_addrs=(0x1020, 0x1040)),
            IRBlock(addr=0x1020, instrs=(_store(0x1020, -14),), successor_addrs=(0x1010,)),
            IRBlock(addr=0x1040, instrs=(), successor_addrs=()),
        ]
    )

    reads = collect_machine_uninitialized_stack_reads_8616(artifact)

    assert reads.complete
    assert reads.reads_uninitialized_before_8616(0x1010, 0x1010, (-14,))


def test_non_frame_addresses_are_refused_without_becoming_evidence() -> None:
    """Unknown, non-SS and non-BP addresses take no part in the analysis."""
    artifact = _artifact(
        [
            IRBlock(
                addr=0x1000,
                instrs=(
                    _load(0x1000, -14, status=AddressStatus.UNKNOWN),
                    _load(0x1004, -14, space=MemSpace.DS),
                    _store(0x1008, -14, base=("sp",)),
                ),
                successor_addrs=(),
            )
        ]
    )

    reads = collect_machine_uninitialized_stack_reads_8616(artifact)

    assert reads.complete
    assert reads.stats == MachineUninitializedStackReadsStats8616(3, 0, 0, 0, 3)
    assert not reads.reads_uninitialized_before_8616(0x1000, 0x1008, (-14,))


def test_artifact_without_its_entry_block_is_a_typed_non_result() -> None:
    """No entry block means no evidence, never an empty proof of uninitialized reads."""
    artifact = IRFunctionArtifact(
        function_addr=0x1000,
        blocks=(IRBlock(addr=0x2000, instrs=(_load(0x2004, -14),)),),
    )

    reads = collect_machine_uninitialized_stack_reads_8616(artifact)

    assert reads == empty_machine_uninitialized_stack_reads_8616(0x1000, failure_count=1)
    assert not reads.complete
    assert reads.function_addr == 0x1000
    assert reads.stats.failure_count == 1
    assert not reads.reads_uninitialized_before_8616(0x2000, 0x2004, (-14,))


def test_block_containing_returns_the_latest_block_at_or_before_the_address() -> None:
    artifact = _artifact(
        [
            IRBlock(addr=0x1000, instrs=(_load(0x1000, -14),), successor_addrs=(0x1010,)),
            IRBlock(addr=0x1010, instrs=(), successor_addrs=()),
        ]
    )

    reads = collect_machine_uninitialized_stack_reads_8616(artifact)

    assert reads.block_containing_8616(0x0FFF) is None
    assert reads.block_containing_8616(0x1000) == 0x1000
    assert reads.block_containing_8616(0x100F) == 0x1000
    assert reads.block_containing_8616(0x1010) == 0x1010
    assert reads.block_containing_8616(0x2000) == 0x1010


def test_an_argument_frame_read_before_any_store_is_machine_evidence() -> None:
    """The machine reads caller-provided argument bytes: BP+4 and above, but never BP+0..3."""
    artifact = _artifact(
        [
            IRBlock(
                addr=0x1000,
                instrs=(
                    _load(0x1000, 8, 2),
                    _load(0x1010, 9, 1),
                    _store(0x1020, 8, 2),
                    _load(0x1030, 8, 2),
                ),
            ),
        ],
    )

    reads = collect_machine_uninitialized_stack_reads_8616(artifact)

    assert reads.complete, (reads.failure, reads.stats)
    assert reads.reads_uninitialized_before_8616(0x1000, 0x1000, (8, 9))
    assert reads.reads_uninitialized_before_8616(0x1000, 0x1010, (9,))
    # After the callee's own store the byte is defined.
    assert not reads.reads_uninitialized_before_8616(0x1000, 0x1030, (8, 9))
    # The saved-BP and return-address region is never argument evidence.
    assert not reads.reads_uninitialized_before_8616(0x1000, 0x1000, (0,))
    assert not reads.reads_uninitialized_before_8616(0x1000, 0x1000, (2,))


def test_saved_bp_bytes_are_machine_stored_by_the_own_push() -> None:
    """BP+0..1 hold the saved BP the callee's own push wrote; reads reproduce the machine."""
    artifact = _artifact(
        [IRBlock(addr=0x1000, instrs=(_load(0x1000, 0), _load(0x1010, 1)))],
    )

    reads = collect_machine_uninitialized_stack_reads_8616(artifact)

    assert reads.complete
    assert reads.reads_uninitialized_before_8616(0x1000, 0x1000, (0,))
    assert reads.reads_uninitialized_before_8616(0x1000, 0x1010, (1,))


def test_an_argument_frame_read_stays_out_when_the_address_is_not_stable() -> None:
    artifact = _artifact(
        [IRBlock(addr=0x1000, instrs=(_load(0x1000, 8, 2, status=AddressStatus.UNKNOWN),))],
    )

    reads = collect_machine_uninitialized_stack_reads_8616(artifact)

    assert reads.complete
    assert not reads.reads_uninitialized_before_8616(0x1000, 0x1000, (8, 9))


def test_a_read_modify_write_instruction_reads_the_unassigned_byte() -> None:
    """A byte an instruction reads and stores back is machine-uninitialized at that instruction."""
    artifact = _artifact(
        [
            IRBlock(
                addr=0x1000,
                instrs=(
                    _load(0x1000, -14),
                    _store(0x1000, -14),
                    _load(0x1010, -14),
                    _load(0x1000, -15),
                    _store(0x1010, -15),
                ),
                successor_addrs=(),
            )
        ]
    )

    reads = collect_machine_uninitialized_stack_reads_8616(artifact)

    assert reads.complete
    # `and byte [bp-0xe], 0xf8` loads the unassigned byte before it stores it.
    assert reads.reads_uninitialized_before_8616(0x1000, 0x1000, (-14,))
    assert reads.unread_bytes_before_8616(0x1000, 0x1000, (-14, -15)) == (-14, -15)
    # The instruction's own store assigns the byte: a later read is defined.
    assert not reads.reads_uninitialized_before_8616(0x1000, 0x1010, (-14,))
    # A pure store closes the span without reading: it is no machine read.
    assert reads.reads_uninitialized_before_8616(0x1000, 0x1000, (-15,))
    assert not reads.reads_uninitialized_before_8616(0x1000, 0x1010, (-15,))
