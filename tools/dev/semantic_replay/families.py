"""Byte fixtures of the eleven required instruction families.

Layer: Tooling/development harness.
Responsibility: name, for every family of the delivery plan, the raw source
bytes, the mutant that must be detected, the typed region the bytes lift to
and what that region needs from its entry. Every fixture also carries one
hand-worked passing input, a neighbor whose outcome is asserted separately
and the registers each of them must leave at the boundary. The expectations
are worked here by hand from the documented x86 rules and share nothing with
the lifter, the importer, the encoder or the replay owner. Raw bytes are lifted
by the existing frontend; a mutant is a second byte sequence lifted by the same
owner, a typed edit of the lifted region or a changed external call contract.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from inertia.ir.core import IRInstr, MemSpace
from inertia.validation.symbolic_region import (
    SymbolicCallArgument8616,
    SymbolicCallContract8616,
    SymbolicMemoryCell8616,
)

from .entry_contract import LOAD_SEGMENT_8616, STACK_POINTER_8616
from .fixtures import ADC16_ADDRESS, lift_block_8616, lost_carry_mutant_8616

__all__ = [
    "ENTRY_REGISTERS_8616",
    "EXPECTED_FLAG_MASK_8616",
    "EXPECTED_REGISTERS_8616",
    "FAMILY_CASES_8616",
    "FIXED_ENTRY_8616",
    "LIFTED_CODE_SEGMENT_8616",
    "RETURN_FRAME_8616",
    "ExpectedVector8616",
    "FamilyCase8616",
    "at_return_8616",
    "family_region_8616",
]

# Only the carry, zero, sign and overflow flags are worked by hand in the vectors.
EXPECTED_FLAG_MASK_8616: int = (1 << 0) | (1 << 6) | (1 << 7) | (1 << 11)
EXPECTED_REGISTERS_8616: tuple[str, ...] = ("ax", "bx", "cx", "dx", "sp", "flags")
ENTRY_REGISTERS_8616: tuple[str, ...] = (*EXPECTED_REGISTERS_8616, "ss", "ds", "es", "cs", "eip", "bp")
# The lifter places the blob at the linear fixture address with a zero code
# segment; the replay owner maps the same bytes at the load segment instead.
LIFTED_CODE_SEGMENT_8616: int = 0
FIXED_ENTRY_8616: tuple[tuple[str, int], ...] = (
    ("sp", STACK_POINTER_8616), ("ss", LOAD_SEGMENT_8616), ("ds", LOAD_SEGMENT_8616), ("es", LOAD_SEGMENT_8616), ("cs", LIFTED_CODE_SEGMENT_8616),
)
# The near16 caller frame: the replay owner leaves the return offset at SS:SP.
RETURN_FRAME_8616: tuple[SymbolicMemoryCell8616, ...] = (SymbolicMemoryCell8616(MemSpace.SS, STACK_POINTER_8616, b"\xf0\xff"),)
_SP_AFTER_RETURN_8616: int = STACK_POINTER_8616 + 2
_RETURN_POP_8616: int = 2
# The baseline fixture addresses its local through BP two bytes below its frame.
_LOCAL_FRAME_BASE_8616: int = STACK_POINTER_8616 + 0x10
_CF_8616: int = 1 << 0
_ZF_8616: int = 1 << 6
_SF_8616: int = 1 << 7
_OF_8616: int = 1 << 11
_NOP_8616: bytes = b"\x90"
_NO_ARGUMENTS_8616: tuple[SymbolicCallArgument8616, ...] = ()
_NEAR_CALLEE_8616: int = 0x1010
_SECOND_CALLEE_8616: int = 0x1012
_INC_AX_RET_8616: bytes = bytes.fromhex("40c3")
_SET_TWO_RET_8616: bytes = bytes.fromhex("b80200bb0000c3")
_INC_CONTRACT_8616: SymbolicCallContract8616 = SymbolicCallContract8616("inc-ax", _NEAR_CALLEE_8616, 2, 0, ("ax", "flags"), _NO_ARGUMENTS_8616)
_SET_CONTRACT_8616: SymbolicCallContract8616 = SymbolicCallContract8616("set-two", _SECOND_CALLEE_8616, 2, 0, ("ax", "bx"), _NO_ARGUMENTS_8616)


def at_return_8616(state: Mapping[str, int]) -> Mapping[str, int]:
    """Return one boundary state as the replay owner observes it at the return.

    The owner observes a return while the frame is still on the stack, so a
    region that ends with ``ret`` shows ``sp`` two bytes below its boundary
    value there.
    """
    if "sp" not in state or state["sp"] < _RETURN_POP_8616:
        return state
    return {**state, "sp": state["sp"] - _RETURN_POP_8616}


@dataclass(frozen=True, )
class ExpectedVector8616:
    """One concrete entry state, the registers it must leave at the region boundary and after the return.

    ``registers`` is what the symbolic region must show at its boundary; when
    the region stops before the return (a bounded loop) ``final`` states what
    the executed fixture leaves after it returns.
    """

    inputs: Mapping[str, int]
    registers: Mapping[str, int]
    final: Mapping[str, int] | None = None

    def after_return(self) -> Mapping[str, int]:
        """Return the registers the executed fixture must leave at the return the replay owner observes."""
        if self.final is not None:
            return self.final
        return at_return_8616(self.registers)


@dataclass(frozen=True, )
class FamilyCase8616:
    """One family row: its bytes, its mutant, its region and its hand-worked vectors.

    ``blocks`` are the addresses of the basic blocks of the region, in path
    order; each is lifted by the existing frontend. With ``control`` the region
    is a path set: its blocks are followed from the first address through
    their branch edges, each at most ``visits`` times, so a loop is bounded.
    ``contracts`` are the
    external effects of the callees; a mutant may change them
    (``mutant_contracts``), the bytes (``mutant``) or the lifted region
    (``typed_mutant``). ``replays`` states whether the existing replay owner
    can execute the fixture in its image. ``detected_at`` is the observation
    the mutant must first differ at in program order: an event before the
    registers at the boundary. The detection is asserted there.
    ``bounded`` states that the region stops before the fixture returns, so
    its boundary state is not the executed final state.
    """

    family: str
    title: str
    source: bytes
    passing: ExpectedVector8616
    neighbor: ExpectedVector8616
    mutant: bytes | None = None
    blocks: tuple[int, ...] = (ADC16_ADDRESS,)
    mutant_blocks: tuple[int, ...] | None = None
    fixed: tuple[tuple[str, int], ...] = ()
    contracts: tuple[SymbolicCallContract8616, ...] = ()
    mutant_contracts: tuple[SymbolicCallContract8616, ...] | None = None
    typed_mutant: Callable[[tuple[IRInstr, ...]], tuple[IRInstr, ...]] | None = None
    replays: bool = True
    control: bool = False
    visits: int = 1
    detected_at: str | None = None
    bounded: bool = False
    #: Entry bytes the typed region reads at a fixed address, and the bytes
    #: the replay owner writes into its guest before the fixture runs.
    memory: tuple[SymbolicMemoryCell8616, ...] = ()
    fixed_memory: tuple[tuple[int, int, bytes], ...] = ()
    #: Boundary registers this fixture states besides the shared set, such as
    #: a segment register the fixture loads.
    observed: tuple[str, ...] = ()

    def side_blocks(self, mutant: bool) -> tuple[int, ...]:
        """Return the basic block addresses of one side's region."""
        return self.mutant_blocks if mutant and self.mutant_blocks is not None else self.blocks

    def side_contracts(self, mutant: bool) -> tuple[SymbolicCallContract8616, ...]:
        """Return the external call contracts of one side's region."""
        return self.mutant_contracts if mutant and self.mutant_contracts is not None else self.contracts


def family_region_8616(code: bytes, blocks: tuple[int, ...]) -> tuple[IRInstr, ...]:
    """Lift the basic blocks of one region in path order and concatenate their typed instructions."""
    region: list[IRInstr] = []
    for address in blocks:
        region.extend(lift_block_8616(code, address).instructions)
    return tuple(region)


def _image_8616(code: bytes, callee_at: int, callee: bytes) -> bytes:
    """Return one fixture image: the code, NOP padding up to ``callee_at`` and the callee."""
    padding = callee_at - ADC16_ADDRESS - len(code)
    if padding < 0:
        raise ValueError("the callee area overlaps the code")
    return code + _NOP_8616 * padding + callee


FAMILY_CASES_8616: dict[str, FamilyCase8616] = {
    "adc16-carry": FamilyCase8616(
        "add-adc-sub-sbb", "add then adc adds the carry",
        bytes.fromhex("01d811cac3"),
        ExpectedVector8616({"ax": 0xFFFF, "bx": 1, "cx": 0, "dx": 0, "flags": 0}, {"ax": 0, "dx": 1, "flags": 0, "sp": _SP_AFTER_RETURN_8616}),
        ExpectedVector8616({"ax": 1, "bx": 2, "cx": 3, "dx": 4, "flags": 0}, {"ax": 3, "dx": 7, "flags": 0, "sp": _SP_AFTER_RETURN_8616}),
        typed_mutant=lambda region: tuple(lost_carry_mutant_8616(region, ADC16_ADDRESS + 2)), detected_at="dx",
    ),
    "sbb16-borrow": FamilyCase8616(
        "add-adc-sub-sbb", "sub then sbb subtracts the borrow",
        bytes.fromhex("29d819cac3"),
        ExpectedVector8616({"ax": 0, "bx": 1, "cx": 0, "dx": 5, "flags": 0}, {"ax": 0xFFFF, "dx": 4, "flags": 0, "sp": _SP_AFTER_RETURN_8616}),
        ExpectedVector8616({"ax": 5, "bx": 3, "cx": 0, "dx": 5, "flags": 0}, {"ax": 2, "dx": 5, "flags": 0, "sp": _SP_AFTER_RETURN_8616}),
        mutant=bytes.fromhex("29d829cac3"), detected_at="dx",
    ),
    "inc-keeps-cf": FamilyCase8616(
        "inc-dec", "inc changes ax and keeps the incoming carry",
        bytes.fromhex("40c3"),
        ExpectedVector8616({"ax": 0x7FFF, "flags": _CF_8616}, {"ax": 0x8000, "flags": _CF_8616 | _SF_8616 | _OF_8616, "sp": _SP_AFTER_RETURN_8616}),
        ExpectedVector8616({"ax": 0xFFFF, "flags": _CF_8616}, {"ax": 0, "flags": _CF_8616 | _ZF_8616, "sp": _SP_AFTER_RETURN_8616}),
        mutant=bytes.fromhex("050100c3"), detected_at="flags",
    ),
    "dec-keeps-cf": FamilyCase8616(
        "inc-dec", "dec changes ax and keeps the incoming carry",
        bytes.fromhex("48c3"),
        ExpectedVector8616({"ax": 1, "flags": _CF_8616}, {"ax": 0, "flags": _CF_8616 | _ZF_8616, "sp": _SP_AFTER_RETURN_8616}),
        ExpectedVector8616({"ax": 0, "flags": _CF_8616}, {"ax": 0xFFFF, "flags": _CF_8616 | _SF_8616, "sp": _SP_AFTER_RETURN_8616}),
        mutant=bytes.fromhex("2d0100c3"), detected_at="flags",
    ),
    "al-ah-lanes": FamilyCase8616(
        "al-ah-ax", "a byte move into al keeps ah",
        bytes.fromhex("b005c3"),
        ExpectedVector8616({"ax": 0x1234, "flags": 0}, {"ax": 0x1205, "flags": 0, "sp": _SP_AFTER_RETURN_8616}),
        ExpectedVector8616({"ax": 0xFF00, "flags": 0}, {"ax": 0xFF05, "flags": 0, "sp": _SP_AFTER_RETURN_8616}),
        mutant=bytes.fromhex("b405c3"), detected_at="ax",
    ),
    # ds is bound one window apart from ss: the same offset through ds is provably another byte, so both vectors
    # tell the override from a plain ds read, and the typed owner needs no unproven overlap to compare them.
    "ss-ds-override": FamilyCase8616(
        "ss-vs-ds", "a segment override reads the same offset through ss, not through ds",
        bytes.fromhex("36a11000c3"),
        ExpectedVector8616(
            {"ax": 0, "flags": 0, "mem:ss:0010": 0xAB, "mem:ss:0011": 0xCD, "mem:ds:0010": 0x11, "mem:ds:0011": 0x22}, {"ax": 0xCDAB, "flags": 0, "sp": _SP_AFTER_RETURN_8616},
        ),
        ExpectedVector8616(
            {"ax": 0, "flags": 0, "mem:ss:0010": 0, "mem:ss:0011": 0, "mem:ds:0010": 0x33, "mem:ds:0011": 0x44}, {"ax": 0, "flags": 0, "sp": _SP_AFTER_RETURN_8616},
        ),
        mutant=bytes.fromhex("a11000c3"), fixed=(("ds", LOAD_SEGMENT_8616 + 0x1000),), detected_at="load:0:space",
    ),
    "lea-address": FamilyCase8616(
        "lea-vs-mov", "lea yields the address, not the content",
        bytes.fromhex("8d4702c3"),
        ExpectedVector8616({"ax": 0, "flags": 0, "mem:ds:0202": 0, "mem:ds:0203": 0}, {"ax": 0x0202, "flags": 0, "sp": _SP_AFTER_RETURN_8616}),
        ExpectedVector8616({"ax": 0, "flags": 0, "mem:ds:0202": 0x02, "mem:ds:0203": 0x02}, {"ax": 0x0202, "flags": 0, "sp": _SP_AFTER_RETURN_8616}),
        mutant=bytes.fromhex("8b4702c3"), fixed=(("bx", 0x0200),), detected_at="load:0:data",
    ),
    "push-pop": FamilyCase8616(
        "push-pop", "push then pop moves ax into bx through the stack",
        bytes.fromhex("505bc3"),
        ExpectedVector8616({"ax": 0xABCD, "flags": 0}, {"ax": 0xABCD, "bx": 0xABCD, "sp": _SP_AFTER_RETURN_8616, "flags": 0}),
        ExpectedVector8616({"ax": 0, "flags": 0}, {"ax": 0, "bx": 0, "sp": _SP_AFTER_RETURN_8616, "flags": 0}),
        # The unbalanced stack shows first where the ret reads its return address, before sp at the boundary.
        mutant=bytes.fromhex("505b83c402c3"), detected_at="load:2:offset",
    ),
    "call-ret-cleanup": FamilyCase8616(
        "call-ret", "a near call returns and leaves sp at the frame",
        _image_8616(bytes.fromhex("e80d00c3"), _NEAR_CALLEE_8616, _INC_AX_RET_8616),
        ExpectedVector8616({"ax": 5, "flags": 0, "call0:ax": 6, "call0:flags": 0}, {"ax": 6, "sp": _SP_AFTER_RETURN_8616, "flags": 0}),
        ExpectedVector8616({"ax": 0xFFFF, "flags": 0, "call0:ax": 0, "call0:flags": _ZF_8616}, {"ax": 0, "sp": _SP_AFTER_RETURN_8616, "flags": _ZF_8616}),
        mutant=_image_8616(bytes.fromhex("e80d0083c402c3"), _NEAR_CALLEE_8616, _INC_AX_RET_8616), blocks=(0x1000, 0x1003),
        contracts=(_INC_CONTRACT_8616,), mutant_contracts=(dataclasses.replace(_INC_CONTRACT_8616, stack_release=2),), detected_at="load:0:offset",
    ),
    "call-far-layout": FamilyCase8616(
        "call-ret", "a far call pushes cs and ip and the far return pops both",
        bytes.fromhex("9a10010001c3"),
        ExpectedVector8616({"ax": 1, "flags": 0, "call0:ax": 7, "call0:flags": 0}, {"ax": 7, "sp": _SP_AFTER_RETURN_8616, "flags": 0}),
        ExpectedVector8616({"ax": 2, "flags": 0, "call0:ax": 9, "call0:flags": 0}, {"ax": 9, "sp": _SP_AFTER_RETURN_8616, "flags": 0}),
        blocks=(0x1000, 0x1005), replays=False,
        contracts=(SymbolicCallContract8616("far-callee", 0x1110, 4, 0, ("ax", "flags"), _NO_ARGUMENTS_8616),),
        mutant_contracts=(SymbolicCallContract8616("far-callee-near-return", 0x1110, 2, 0, ("ax", "flags"), _NO_ARGUMENTS_8616),),
        detected_at="load:0:offset",
    ),
    "nested-calls": FamilyCase8616(
        "nested-calls", "two calls with distinct responses",
        _image_8616(bytes.fromhex("e80d00e80c00c3"), _NEAR_CALLEE_8616, _INC_AX_RET_8616 + _SET_TWO_RET_8616),
        ExpectedVector8616(
            {"ax": 5, "bx": 9, "flags": 0, "call0:ax": 6, "call0:flags": 0, "call1:ax": 2, "call1:bx": 0},
            {"ax": 2, "bx": 0, "sp": _SP_AFTER_RETURN_8616, "flags": 0},
        ),
        ExpectedVector8616(
            {"ax": 0xFFFF, "bx": 9, "flags": 0, "call0:ax": 0, "call0:flags": _ZF_8616, "call1:ax": 2, "call1:bx": 0},
            {"ax": 2, "bx": 0, "sp": _SP_AFTER_RETURN_8616, "flags": _ZF_8616},
        ),
        mutant=_image_8616(bytes.fromhex("e80d00e80a00c3"), _NEAR_CALLEE_8616, _INC_AX_RET_8616 + _SET_TWO_RET_8616),
        blocks=(0x1000, 0x1003, 0x1006), contracts=(_INC_CONTRACT_8616, _SET_CONTRACT_8616), detected_at="call:1:target",
    ),
    "adjacent-bits": FamilyCase8616(
        "adjacent-fields", "one mask bit sets one field",
        bytes.fromhex("0d1000c3"),
        ExpectedVector8616({"ax": 0, "flags": 0}, {"ax": 0x0010, "flags": 0, "sp": _SP_AFTER_RETURN_8616}),
        ExpectedVector8616({"ax": 0x0020, "flags": 0}, {"ax": 0x0030, "flags": 0, "sp": _SP_AFTER_RETURN_8616}),
        mutant=bytes.fromhex("0d2000c3"), detected_at="ax",
    ),
    "cmp-jcc-boundary": FamilyCase8616(
        "cmp-jcc", "a signed compare below one at the sign boundary guards two returns",
        bytes.fromhex("39d87c04b80100c3b80200c3"),
        ExpectedVector8616({"ax": 0x8000, "bx": 1, "flags": 0}, {"ax": 2, "flags": _OF_8616, "sp": _SP_AFTER_RETURN_8616}),
        ExpectedVector8616({"ax": 0x7FFF, "bx": 1, "flags": 0}, {"ax": 1, "flags": 0, "sp": _SP_AFTER_RETURN_8616}),
        mutant=bytes.fromhex("39d87d04b80100c3b80200c3"), blocks=(0x1000, 0x1004, 0x1008),
        mutant_blocks=(0x1000, 0x1004, 0x1008), control=True, detected_at="reach:0x1004:coverage",
    ),
    # The loader fixture (``mz.relocatable_mz_8616``): the bytes the loader holds
    # after it relocates the segment word of ``mov ax, imm16``; the mutant is
    # the raw image, which still carries the link-time segment.
    "mz-relocation": FamilyCase8616(
        "loader:mz", "a relocated segment word selects the data paragraph of the image",
        bytes.fromhex("b801018ed8a10000c3"),
        ExpectedVector8616({"flags": 0}, {"ax": 0x1234, "ds": 0x0101, "sp": _SP_AFTER_RETURN_8616, "flags": 0}),
        ExpectedVector8616({"flags": _CF_8616}, {"ax": 0x1234, "ds": 0x0101, "sp": _SP_AFTER_RETURN_8616, "flags": _CF_8616}),
        mutant=bytes.fromhex("b801008ed8a10000c3"), detected_at="ds",
        memory=(SymbolicMemoryCell8616(MemSpace.DS, 0, b"\x34\x12"),), fixed_memory=((0x0101, 0x0000, b"\x34\x12"),), observed=("ds",),
    ),
    # The recorded baseline failure (``baseline.B0_BASELINE_8616``) on five bytes: a
    # rewrite drops the store that defines the local at BP-0x14, so the read
    # that follows takes whatever byte the frame holds there.
    "undefined-stack-read": FamilyCase8616(
        "baseline", "a rewrite that drops the store defining a stack local leaves its read undefined",
        bytes.fromhex("8946ec8b56ecc3"),
        ExpectedVector8616({"ax": 0x1234, "flags": 0}, {"dx": 0x1234, "sp": _SP_AFTER_RETURN_8616, "flags": 0}),
        ExpectedVector8616({"ax": 0, "flags": 0, "mem:ss:7efc": 0, "mem:ss:7efd": 0}, {"dx": 0, "sp": _SP_AFTER_RETURN_8616, "flags": 0}),
        mutant=bytes.fromhex("8b56ecc3"), fixed=(("bp", _LOCAL_FRAME_BASE_8616),), detected_at="store:0:data",
    ),
    # ``cmp ax, bx`` with 0x7FFF - 0x8000 borrows (CF), leaves a negative result
    # (SF) and overflows for the signed operands (OF); ``jb`` then takes the
    # far return. The mutant ``jae`` swaps which inputs reach which return, so
    # the first difference is the entry domain that reaches the fall-through.
    "cmp-jcc-unsigned": FamilyCase8616(
        "cmp-jcc", "an unsigned compare below one at the sign boundary guards two returns",
        bytes.fromhex("39d87204b80100c3b80200c3"),
        ExpectedVector8616({"ax": 0x7FFF, "bx": 0x8000, "flags": 0}, {"ax": 2, "flags": _CF_8616 | _SF_8616 | _OF_8616, "sp": _SP_AFTER_RETURN_8616}),
        ExpectedVector8616({"ax": 0x8000, "bx": 0x7FFF, "flags": 0}, {"ax": 1, "flags": _OF_8616, "sp": _SP_AFTER_RETURN_8616}),
        mutant=bytes.fromhex("39d87304b80100c3b80200c3"), blocks=(0x1000, 0x1004, 0x1008),
        mutant_blocks=(0x1000, 0x1004, 0x1008), control=True, detected_at="reach:0x1004:coverage",
    ),
    # ``test cx, cx`` then ``jz`` leaves a zero count to the second return; any
    # other count runs ``loop`` at 0x1004, which decrements the count and
    # branches back to itself. The mutant ``jnz`` sends a nonzero count out
    # unchanged and a zero count into the loop, where the count wraps and the
    # back edge is reached: the first difference is that exit at its bound.
    "loop-pretest": FamilyCase8616(
        "loop-exits", "a pre-test skips the loop for zero and runs it once for one",
        bytes.fromhex("85c97403e2fec3c3"),
        ExpectedVector8616({"cx": 1, "flags": 0}, {"cx": 0, "sp": _SP_AFTER_RETURN_8616, "flags": 0}),
        ExpectedVector8616({"cx": 0, "flags": 0}, {"cx": 0, "sp": _SP_AFTER_RETURN_8616, "flags": _ZF_8616}),
        mutant=bytes.fromhex("85c97503e2fec3c3"), blocks=(0x1000, 0x1004, 0x1006, 0x1007),
        mutant_blocks=(0x1000, 0x1004, 0x1006, 0x1007), control=True, visits=3, detected_at="coverage:jump:0x1004:coverage",
    ),
    "loop-exit-test": FamilyCase8616(
        "loop-exits", "a loop counts cx down to zero; the region is bounded to two iterations",
        bytes.fromhex("e2fec3"),
        ExpectedVector8616({"cx": 3, "flags": 0}, {"cx": 1, "sp": STACK_POINTER_8616, "flags": 0}, {"cx": 0, "sp": STACK_POINTER_8616, "flags": 0}),
        ExpectedVector8616({"cx": 1, "flags": 0}, {"cx": 0, "sp": STACK_POINTER_8616, "flags": 0}, {"cx": 0, "sp": STACK_POINTER_8616, "flags": 0}),
        mutant=bytes.fromhex("e3fec3"), mutant_blocks=(0x1000,), control=True, visits=2, detected_at="coverage:jump:0x1000:coverage", bounded=True,
    ),
}
