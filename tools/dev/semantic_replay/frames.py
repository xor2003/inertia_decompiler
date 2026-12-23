"""Frame reads of a real function under the credit rules of its def-use evidence.

Layer: Tooling/development harness.
Responsibility: lift the blocks of one function of a real executable through
the existing frontend and importer, encode one named path of it with the
symbolic owner, and list the frame reads that path leaves undefined under a
stated credit rule: every store the path performs (what the machine does),
or only the stores the def-use evidence of the validation credits (what the
validation sees). A read undefined under the second rule and defined under
the first is a read the evidence rule cannot credit, not one the machine
leaves undefined. The result covers the named path under its stated entry
premises: it is no function proof and it repairs nothing.
"""

from __future__ import annotations

import dataclasses
import pathlib
from collections.abc import Mapping, Sequence
from enum import StrEnum

import angr

import inertia.frontend.x86_16.load_dos_mz  # noqa: F401 - registers the DOS MZ backend before any load
from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr, MemSpace
from inertia.ir.machine_uninitialized_stack_reads import _frame_address_bytes_8616
from inertia.validation.symbolic_encoding import SymbolicEncodingRefusal8616
from inertia.validation.symbolic_region import (
    SymbolicAccessKind8616,
    SymbolicCallContract8616,
    SymbolicFrameSlot8616,
    SymbolicMemoryBinding8616,
    SymbolicMemoryRelation8616,
    SymbolicRegionEncoder8616,
)
from tools.dev.semantic_replay.fixtures import (
    C_ENTRY_FLAGS_MASK_8616,
    EncodedViews8616,
    LiftedBlock8616,
    RegionSetup8616,
    lift_loaded_block_8616,
)
from tools.dev.semantic_replay.paths import EncodedPath8616, encode_named_path_8616

__all__ = [
    "STRVAL_FRAME_EDGES_8616",
    "STRVAL_FRAME_PATH_8616",
    "FrameCreditRule8616",
    "FrameViews8616",
    "SymbolicFrameAccess8616",
    "SymbolicFrameRead8616",
    "evidence_owner_artifact_8616",
    "frame_accesses_8616",
    "lift_function_blocks_8616",
    "load_executable_8616",
    "strval_frame_views_8616",
    "undefined_frame_reads_8616",
]

# Machine control that leaves no fallthrough edge.
_NO_FALLTHROUGH_8616: frozenset[str] = frozenset({"RET", "JMP"})

# ``main`` of STRVAL.EXE, the recorded baseline failure B0: where it starts, where the
# startup routine that follows it starts, and the linear base the sweep loads the image at.
STRVAL_ENTRY_8616: int = 0x1FDF
STRVAL_LIMIT_8616: int = 0x211E
STRVAL_LOAD_BASE_8616: int = 0x1F50
# The path on which every comparison of the shifted record succeeds: it reaches the by-value
# argument pushes of ``mixrec_score``, the reads the record names. An edge is taken when the
# path continues at the typed target of the block's conditional exit; the lifter states every
# one of these exits towards the address the machine branch does not jump to.
STRVAL_FRAME_PATH_8616: tuple[int, ...] = (
    0x1FDF, 0x1FE8, 0x202D, 0x2050, 0x205A, 0x2064, 0x206A, 0x2073, 0x207E,
    0x2089, 0x2097, 0x209C, 0x20A5, 0x20AE, 0x20B8, 0x20C2, 0x20C8, 0x20D1,
)
STRVAL_FRAME_EDGES_8616: tuple[bool, ...] = (False, False, False, True, False, False, False, True, False, False, False, True)
STRVAL_REGISTERS_8616: tuple[str, ...] = ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "flags", "ss", "ds", "es", "cs")
# The frontend holds the image at one linear base: the importer emits the return offset of a
# call as the linear instruction address, which is the code segment register holding zero.
STRVAL_FIXED_8616: tuple[tuple[str, int], ...] = (("cs", 0),)
# Entry premise from outside the function: the startup routine of this executable sets ``ds``
# from ``ss`` at 0x2144 (``push ss; pop ds``) before it calls ``main``, so both reach one backing.
STRVAL_DS_SS_8616: SymbolicMemoryBinding8616 = SymbolicMemoryBinding8616(
    MemSpace.DS, MemSpace.SS, SymbolicMemoryRelation8616.SHARED, "STRVAL.EXE startup 0x2144: push ss; pop ds",
)
# External effects of the callees on the path, stated by the MSC 5.1 small-model convention:
# ``_achkstk`` (0x2366) returns through ``jmp cx`` and leaves the frame size of ``ax`` on the
# stack; a C function answers in its scratch registers and preserves the others.
STRVAL_CONTRACTS_8616: tuple[SymbolicCallContract8616, ...] = (
    SymbolicCallContract8616("achkstk", 0x2366, 2, 0, ("bx", "cx"), (), "ax"),
    SymbolicCallContract8616("shift_mixrec", 0x1F60, 2, 0, ("ax", "bx", "cx", "dx", "es")),
    SymbolicCallContract8616("mixrec_score", 0x1FB6, 2, 0, ("ax", "bx", "cx", "dx", "es")),
)


class FrameCreditRule8616(StrEnum):
    """Which stores of a path define the frame bytes a later read finds defined."""

    EVERY_STORE = "every-store"
    BP_RELATIVE_STORE = "bp-relative-store"


@dataclasses.dataclass(frozen=True, )
class SymbolicFrameAccess8616:
    """One typed memory access of an encoded path and the frame bytes it reaches.

    ``slot`` is the frame slot of the first byte, or ``None`` when the access
    reaches no frame byte; ``bytes`` names the slot of every byte.
    ``defined`` is the owner's verdict per byte on whether an earlier store
    of the path wrote it. ``bp_relative`` tells whether the evidence rule of
    the validation judges this access at all.
    """

    kind: SymbolicAccessKind8616
    address: int
    #: The logical space the typed access used; a frame byte reached through another
    #: segment register was proven to lie in the stack space all the same.
    space: MemSpace
    size: int
    slot: SymbolicFrameSlot8616 | None
    bytes: tuple[SymbolicFrameSlot8616 | None, ...]
    defined: tuple[bool | None, ...]
    #: The typed address is a stable stack address over ``bp`` alone at a constant offset: the
    #: evidence rule credits a store with it and judges a load with it. A frame byte reached
    #: through ``sp``, a pointer or another segment register is not of that shape.
    bp_relative: bool

    @property
    def identity(self) -> str:
        """Return the def-use identity of the access: the slot of its first byte and its width, such as ``SS:BP-0x14:size2``."""
        if self.slot is None:
            raise ValueError("an access outside the frame has no frame identity")
        return f"{self.slot.identity}:size{self.size}"


@dataclasses.dataclass(frozen=True, )
class SymbolicFrameRead8616:
    """One frame read a credit rule leaves with a byte no credited store wrote before it.

    ``undefined`` lists the positions of those bytes in the access.
    """

    address: int
    size: int
    slot: SymbolicFrameSlot8616
    undefined: tuple[int, ...]

    @property
    def identity(self) -> str:
        """Return the def-use identity of the read: the slot of its first byte and its width, such as ``SS:BP-0x14:size2``."""
        return f"{self.slot.identity}:size{self.size}"


@dataclasses.dataclass(frozen=True, )
class FrameViews8616:
    """Both credit views of one encoded path of a real function."""

    blocks: Mapping[int, LiftedBlock8616]
    path: EncodedPath8616
    accesses: tuple[SymbolicFrameAccess8616, ...]
    #: The reads the machine program leaves undefined: no store of the path wrote the byte.
    machine: tuple[SymbolicFrameRead8616, ...]
    #: The reads the evidence rule of the validation leaves undefined.
    evidence_rule: tuple[SymbolicFrameRead8616, ...]


def load_executable_8616(data: bytes, directory: pathlib.Path, *, base: int) -> angr.Project:
    """Load one real executable through the existing MZ loader backend at ``base``.

    The loader applies the relocations of the image itself; unlike the
    minimal fixture, a real image states no relocation to read back.
    """
    path = directory / "image.exe"
    path.write_bytes(data)
    return angr.Project(str(path), auto_load_libs=False, simos="DOS", main_opts={"base_addr": base})


def lift_function_blocks_8616(project: angr.Project, entry: int, limit: int) -> dict[int, LiftedBlock8616]:
    """Lift every block the frontend reaches from ``entry`` while the address stays below ``limit``.

    A block that returns or jumps has no fallthrough edge; every other block
    also continues at its fallthrough address.
    """
    found: dict[int, LiftedBlock8616] = {}
    pending: list[int] = [entry]
    while pending:
        address = pending.pop()
        if address in found or not entry <= address < limit:
            continue
        block = lift_loaded_block_8616(project, address)
        found[address] = block
        pending.extend(block.successors)
        if str(block.instructions[-1].op) not in _NO_FALLTHROUGH_8616:
            pending.append(block.fallthrough)
    if entry not in found:
        raise ValueError(f"the frontend lifts no block at the function entry {entry:#x}")
    return found


def _successors_8616(block: LiftedBlock8616) -> tuple[int, ...]:
    """Return the addresses control can reach after one block."""
    if str(block.instructions[-1].op) in _NO_FALLTHROUGH_8616:
        return block.successors
    return (*block.successors, block.fallthrough)


def evidence_owner_artifact_8616(blocks: Mapping[int, LiftedBlock8616], function: int) -> IRFunctionArtifact:
    """Assemble lifted blocks as the typed function artifact the evidence owner of the validation reads."""
    return IRFunctionArtifact(
        function_addr=function,
        blocks=tuple(
            IRBlock(address, block.instructions, (), _successors_8616(block)) for address, block in sorted(blocks.items())
        ),
        refusals=(),
    )


def _continues_8616(before: Sequence[SymbolicFrameSlot8616 | None], after: Sequence[SymbolicFrameSlot8616 | None]) -> bool:
    """Return whether the bytes of one typed access are the bytes that follow those of an earlier access of one instruction.

    Bytes outside the frame always continue; a frame byte continues when it is the byte after the last frame byte, of the same name and generation.
    """
    if all(slot is None for slot in before) and all(slot is None for slot in after):
        return True
    if not before or not after or before[-1] is None or after[0] is None:
        return False
    last, first = before[-1], after[0]
    assert last is not None and first is not None
    return (
        (last.base, last.generation) == (first.base, first.generation)
        and ((last.displacement + 1) & 0xFFFF) == (first.displacement & 0xFFFF)
    )


def frame_accesses_8616(
    instructions: Sequence[IRInstr], encoder: SymbolicRegionEncoder8616,
) -> tuple[SymbolicFrameAccess8616, ...]:
    """Group the byte events of one encoded path into the machine accesses that produced them.

    Every typed load or store of the path produces exactly its width in byte
    events of its kind, in order, so events pair with instructions without
    matching addresses. The importer emits one typed access per byte of a
    machine access: consecutive accesses of one kind at one instruction
    address whose bytes continue each other are one machine access, and its
    width is the width the machine instruction reads or writes.
    """
    loads, stores = iter(encoder.loads()), iter(encoder.stores())
    accesses: list[SymbolicFrameAccess8616] = []
    for instruction in instructions:
        operation = str(instruction.op)
        if operation not in ("LOAD", "STORE"):
            continue
        events = tuple(next(loads if operation == "LOAD" else stores) for _ in range(instruction.size))
        slots = tuple(event.frame for event in events)
        if any(slot is None for slot in slots) != all(slot is None for slot in slots):
            raise ValueError(f"the {operation} at {instruction.addr:#x} reaches the frame through some of its bytes only")
        address = instruction.addr
        assert address is not None  # the lift refuses an instruction without a source address
        defined = tuple(event.defined for event in events)
        previous = accesses[-1] if accesses else None
        if previous is not None and (previous.address, previous.kind) == (address, events[0].kind) and _continues_8616(previous.bytes, slots):
            accesses[-1] = dataclasses.replace(
                previous, size=previous.size + instruction.size, bytes=(*previous.bytes, *slots), defined=(*previous.defined, *defined),
            )
            continue
        accesses.append(
            SymbolicFrameAccess8616(
                events[0].kind, address, events[0].space, instruction.size, slots[0], slots, defined, _frame_address_bytes_8616(instruction.args[0]) is not None,
            )
        )
    return tuple(accesses)


def undefined_frame_reads_8616(
    accesses: Sequence[SymbolicFrameAccess8616], rule: FrameCreditRule8616,
) -> tuple[SymbolicFrameRead8616, ...]:
    """Return, in program order, the frame reads that ``rule`` leaves with a byte no credited store wrote.

    A store counts under ``EVERY_STORE`` whatever way it reaches the frame;
    under ``BP_RELATIVE_STORE`` only when the evidence rule credits it. A
    byte the path never stores is undefined under every rule.
    """
    defined: set[SymbolicFrameSlot8616] = set()
    reads: list[SymbolicFrameRead8616] = []
    for access in accesses:
        if access.slot is None:
            continue
        if access.kind is SymbolicAccessKind8616.STORE:
            if rule is FrameCreditRule8616.EVERY_STORE or access.bp_relative:
                defined.update(slot for slot in access.bytes if slot is not None)
            continue
        undefined = tuple(position for position, slot in enumerate(access.bytes) if slot not in defined)
        if undefined:
            reads.append(SymbolicFrameRead8616(access.address, access.size, access.slot, undefined))
    return tuple(reads)


def strval_frame_views_8616(data: bytes, directory: pathlib.Path) -> FrameViews8616:
    """Lift ``main`` of the recorded STRVAL.EXE image and return both credit views of the path to its argument pushes."""
    blocks = lift_function_blocks_8616(
        load_executable_8616(data, directory, base=STRVAL_LOAD_BASE_8616), STRVAL_ENTRY_8616, STRVAL_LIMIT_8616,
    )
    setup = RegionSetup8616(
        registers=STRVAL_REGISTERS_8616, observed=(), fixed=STRVAL_FIXED_8616, bindings=(STRVAL_DS_SS_8616,),
        entries=tuple(blocks), contracts=STRVAL_CONTRACTS_8616, flags_mask=C_ENTRY_FLAGS_MASK_8616,
    )
    path = encode_named_path_8616(blocks, EncodedViews8616((), (), setup=setup), STRVAL_FRAME_PATH_8616, STRVAL_FRAME_EDGES_8616)
    if isinstance(path, SymbolicEncodingRefusal8616):
        raise ValueError(f"the path to the argument pushes of main does not encode: {path.detail}")
    instructions = tuple(item for address in path.blocks for item in blocks[address].instructions)
    accesses = frame_accesses_8616(instructions, path.encoder)
    return FrameViews8616(
        blocks, path, accesses,
        undefined_frame_reads_8616(accesses, FrameCreditRule8616.EVERY_STORE),
        undefined_frame_reads_8616(accesses, FrameCreditRule8616.BP_RELATIVE_STORE),
    )
