"""The frame reads of the real baseline function under both credit rules.

Controls: the recorded cause of B0 is reproduced on the real function. The
path of ``main`` of STRVAL.EXE that reaches its by-value argument pushes is
lifted through the real frontend and encoded by the symbolic owner with the
``SS:BP`` locals as named frame slots. Under the credit rule of the def-use
evidence (BP-relative stack stores only) the three recorded reads are
undefined; under every store the path performs two of them are defined, by
the string-copy stores that reach the frame through ``es`` loaded from
``ss``, and only the padding byte of ``orig`` is never stored. The evidence
owner of the validation itself agrees at every stack read of the path. The
named path encoding refuses an edge list that does not match its blocks, and
a byte no credited store wrote is undefined under a credit rule alone.
"""

from __future__ import annotations

import hashlib
import pathlib
import typing

import pytest
import z3

from inertia.ir.core import MemSpace
from inertia.ir.machine_uninitialized_stack_reads import collect_machine_uninitialized_stack_reads_8616
from inertia.validation.symbolic_encoding import SymbolicEncodingRefusal8616
from inertia.validation.symbolic_region import SymbolicAccessKind8616, SymbolicFrameBase8616, SymbolicFrameSlot8616
from tools.dev.semantic_replay.baseline import B0_BASELINE_8616, baseline_identities_8616, baseline_input_path_8616
from tools.dev.semantic_replay.fixtures import EncodedViews8616, RegionSetup8616, lift_block_8616
from tools.dev.semantic_replay.frames import (
    STRVAL_ENTRY_8616,
    STRVAL_FRAME_EDGES_8616,
    STRVAL_FRAME_PATH_8616,
    FrameCreditRule8616,
    SymbolicFrameAccess8616,
    SymbolicFrameRead8616,
    evidence_owner_artifact_8616,
    strval_frame_views_8616,
    undefined_frame_reads_8616,
)
from tools.dev.semantic_replay.paths import EncodedPath8616, encode_named_path_8616

_REPOSITORY_8616 = pathlib.Path(__file__).resolve().parents[3]
_RECORDED_INPUT_8616 = _REPOSITORY_8616 / baseline_input_path_8616(B0_BASELINE_8616)


def _sites_8616(reads: tuple[SymbolicFrameRead8616, ...]) -> dict[str, tuple[int, ...]]:
    """Return the instruction addresses of the undefined frame reads of each def-use identity."""
    sites: dict[str, list[int]] = {}
    for read in reads:
        sites.setdefault(read.identity, []).append(read.address)
    return {identity: tuple(addresses) for identity, addresses in sites.items()}


def _undefined_8616(access: SymbolicFrameAccess8616) -> tuple[int, ...]:
    """Return the byte positions of one access whose byte no earlier store provably wrote."""
    return tuple(position for position, defined in enumerate(access.defined) if defined is not True)


def _access_8616(
    kind: SymbolicAccessKind8616, address: int, space: MemSpace, slots: tuple[SymbolicFrameSlot8616, ...], defined: tuple[bool | None, ...],
    bp_relative: bool,
) -> SymbolicFrameAccess8616:
    """Return one machine access of consecutive frame bytes."""
    return SymbolicFrameAccess8616(kind, address, space, len(slots), slots[0], slots, defined, bp_relative)


@pytest.mark.skipif(
    not _RECORDED_INPUT_8616.is_file(),
    reason="the recorded input is an ignored sweep artifact of the compiler coverage plan",
)
def test_the_recorded_reads_are_undefined_under_the_evidence_rule_and_defined_by_the_machine(tmp_path: pathlib.Path) -> None:
    data = _RECORDED_INPUT_8616.read_bytes()
    # The evidence belongs to the input the record names.
    assert hashlib.sha256(data).hexdigest() == B0_BASELINE_8616.input_sha256
    views = strval_frame_views_8616(data, tmp_path)
    assert views.path.blocks == STRVAL_FRAME_PATH_8616 and views.path.edges == STRVAL_FRAME_EDGES_8616
    # The path ends after the call that consumes the argument pushes.
    assert (views.path.exit_kind, views.path.exit_target) == ("jump", 0x20E0)

    frame = [access for access in views.accesses if access.slot is not None]
    loads = [access for access in frame if access.kind is SymbolicAccessKind8616.LOAD]
    # The machine program: the owner's own verdict per byte and the credit of every store name one undefined read.
    assert sorted((access.identity, _undefined_8616(access)) for access in loads if _undefined_8616(access)) == [("SS:BP-0x8:size2", (1,))]
    assert [(read.identity, read.undefined) for read in views.machine] == [("SS:BP-0x8:size2", (1,))]
    assert all(all(defined is None for defined in access.defined) for access in frame if access.kind is SymbolicAccessKind8616.STORE)
    # Every frame byte of the path lies in the frame the prologue established, except the frame pointer it saved.
    names = {slot for access in frame for slot in access.bytes if slot is not None}
    assert {slot.identity for slot in names if slot.base is SymbolicFrameBase8616.SP} == {"SS:SP+0x0", "SS:SP+0x1"}
    assert all(slot.generation == 0 for slot in names) and len(names) == 52

    # The validation's evidence rule: the three recorded reads are undefined on it, at the argument pushes.
    sites = _sites_8616(views.evidence_rule)
    recorded = {identity.removeprefix("uninitialized-read:stack-local:") for identity in baseline_identities_8616(B0_BASELINE_8616)}
    assert recorded == {"SS:BP-0x14:size2", "SS:BP-0xe:size2", "SS:BP-0x8:size2"} and recorded <= set(sites)
    # The compare, the move into dx and the argument push read the high word of the total; the compare and the move
    # into al read the tag byte.
    assert sites["SS:BP-0x8:size2"] == (0x2027,) and sites["SS:BP-0xe:size2"] == (0x2064, 0x208C, 0x20D1)
    assert sites["SS:BP-0x14:size2"] == (0x20DA,) and sites["SS:BP-0x14:size1"] == (0x2047, 0x2073)
    assert {read.identity: read.undefined for read in views.evidence_rule}["SS:BP-0x8:size2"] == (1,)

    # Why the rule cannot credit them: the string copies store the record through es at the frame pointer and are no
    # BP-relative stack stores; the padding byte of orig is stored by nothing at all.
    copies = [access for access in frame if access.kind is SymbolicAccessKind8616.STORE and not access.bp_relative and access.space is MemSpace.ES]
    assert sorted({(access.address, access.slot.identity if access.slot else None) for access in copies}) == [
        (0x2037, "SS:BP-0x14"), (0x2038, "SS:BP-0x12"), (0x2039, "SS:BP-0x10"), (0x203A, "SS:BP-0xe"),
        (0x2043, "SS:BP-0x20"), (0x2044, "SS:BP-0x1e"), (0x2045, "SS:BP-0x1c"), (0x2046, "SS:BP-0x1a"),
    ]
    assert not [access for access in frame if access.kind is SymbolicAccessKind8616.STORE and any(slot.identity == "SS:BP-0x7" for slot in access.bytes if slot)]
    # The first read the two views disagree on, in program order, is the pop of the segment register that the push
    # through sp stored; on a recorded slot it is the first comparison of the shifted record.
    machine = {(read.address, read.identity) for read in views.machine}
    disagreeing = [read for read in views.evidence_rule if (read.address, read.identity) not in machine]
    assert [(read.address, read.identity) for read in disagreeing[:2]] == [(0x2036, "SS:BP-0x28:size2"), (0x2042, "SS:BP-0x28:size2")]
    recorded_slots = {identity.split(":size")[0] for identity in recorded}
    first = next(read for read in disagreeing if read.slot.identity in recorded_slots)
    assert (first.address, first.identity) == (0x2047, "SS:BP-0x14:size1")

    # The evidence owner of the validation, on the same lifted blocks, agrees at every stack read of the path it
    # judges, the bp-relative ones; the pop of the segment register reads through sp and gets no verdict from it.
    owner = collect_machine_uninitialized_stack_reads_8616(evidence_owner_artifact_8616(views.blocks, STRVAL_ENTRY_8616))
    assert owner.complete and owner.stats.failure_count > 0 and owner.stats.materialized_count == owner.stats.classified_fact_count
    stack = [item for item in loads if item.space is MemSpace.SS]
    assert [hex(item.address) for item in stack if not item.bp_relative] == ["0x2036", "0x2042"]
    for access in stack:
        assert access.slot is not None
        block = owner.block_containing_8616(access.address)
        assert block is not None
        unread = owner.unread_bytes_before_8616(block, access.address, [access.slot.displacement + position for position in range(access.size)])
        rule = next((read for read in views.evidence_rule if read.address == access.address and read.slot == access.slot), None)
        offsets = tuple(access.slot.displacement + position for position in rule.undefined) if rule is not None and access.bp_relative else ()
        assert sorted(unread) == sorted(offsets), (access.identity, access.address)


def _under_guard_8616(path: object, view: str, expected: int) -> None:
    """Require that one register view equals ``expected`` wherever the guard of the path holds."""
    encoder = typing.cast("EncodedPath8616", path).encoder
    guard = typing.cast("EncodedPath8616", path).guard
    lane = encoder.read_register(view)
    assert lane is not None and guard is not None
    solver = z3.Solver()
    solver.add(guard, lane.value != z3.BitVecVal(expected, lane.bits))
    assert solver.check() == z3.unsat


def test_the_named_path_encoding_refuses_edges_that_do_not_match_its_blocks() -> None:
    # cmp ax, 1; jne 0x1009; mov al, 0x2a; mov ah, 0x1b; mov bl, 5
    code = bytes.fromhex("3d01007504b02ab41bb305")
    first = lift_block_8616(code, 0x1000)
    loaded = lift_block_8616(code, 0x1005)
    other = lift_block_8616(code, 0x1009)
    assert [str(block.instructions[-1].op) for block in (first, loaded, other)] == ["CJMP", "MOV", "MOV"]
    assert (first.fallthrough, loaded.fallthrough, other.fallthrough) == (0x1005, 0x100B, 0x100B)
    blocks = {0x1000: first, 0x1005: loaded, 0x1009: other}
    views = EncodedViews8616((), (), setup=RegionSetup8616(entries=(0x1000, 0x1005, 0x1009)))
    # The lifter states the exit of the machine branch towards the address that branch does not jump to.
    assert int(first.instructions[-1].args[1].const) == 0x1005
    for visited, edges, message in (
        ((0x1000, 0x1005), (True, True), "2 edges for 1 conditional exits"),
        ((0x1000, 0x1009), (True,), r"continues at 0x1009 where control goes to 0x1005"),
        ((0x1000, 0x1005), (False,), r"continues at 0x1005 where control goes to 0x1009"),
        ((0x1000, 0x1005, 0x1009), (True,), r"continues at 0x1009 where control goes to 0x100b"),
    ):
        with pytest.raises(ValueError, match=message):
            encode_named_path_8616(blocks, views, visited, edges)
    with pytest.raises(ValueError, match="the named path visits 0x100b, which the region does not hold"):
        encode_named_path_8616({0x1000: first, 0x1005: loaded}, views, (0x1000, 0x1005, 0x100B), (True,))
    # The path that takes the typed exit runs to the address after its block: its state holds under its guard.
    path = encode_named_path_8616(blocks, views, (0x1000, 0x1005), (True,))
    assert not isinstance(path, SymbolicEncodingRefusal8616) and (path.exit_kind, path.exit_target) == ("jump", 0x100B)
    assert path.guard is not None
    _under_guard_8616(path, "al", 0x2A)
    # The other edge continues where control goes when the typed condition fails.
    skipped = encode_named_path_8616(blocks, views, (0x1000, 0x1009), (False,))
    assert not isinstance(skipped, SymbolicEncodingRefusal8616) and (skipped.exit_kind, skipped.exit_target) == ("jump", 0x100B)
    _under_guard_8616(skipped, "bl", 0x05)


def test_a_byte_no_credited_store_wrote_is_undefined_under_that_rule_alone() -> None:
    tag = SymbolicFrameSlot8616(1, SymbolicFrameBase8616.BP, -0x14)
    following = SymbolicFrameSlot8616(2, SymbolicFrameBase8616.BP, -0x13)
    low = SymbolicFrameSlot8616(3, SymbolicFrameBase8616.BP, -0x8)
    padding = SymbolicFrameSlot8616(4, SymbolicFrameBase8616.BP, -0x7)
    accesses = (
        _access_8616(SymbolicAccessKind8616.STORE, 0x2006, MemSpace.SS, (low,), (None,), True),
        _access_8616(SymbolicAccessKind8616.STORE, 0x2037, MemSpace.ES, (tag, following), (None, None), False),
        _access_8616(SymbolicAccessKind8616.STORE, 0x2036, MemSpace.SS, (tag,), (None,), False),
        _access_8616(SymbolicAccessKind8616.LOAD, 0x20DA, MemSpace.SS, (tag, following), (True, True), True),
        _access_8616(SymbolicAccessKind8616.LOAD, 0x2027, MemSpace.SS, (low, padding), (True, False), True),
    )
    # The copy through es is no credited store: only the rule that credits every store finds the tag defined.
    assert undefined_frame_reads_8616(accesses, FrameCreditRule8616.EVERY_STORE) == (SymbolicFrameRead8616(0x2027, 2, low, (1,)),)
    rule = undefined_frame_reads_8616(accesses, FrameCreditRule8616.BP_RELATIVE_STORE)
    assert [(read.identity, read.undefined) for read in rule] == [("SS:BP-0x14:size2", (0, 1)), ("SS:BP-0x8:size2", (1,))]
