"""A string instruction's index register related to the frame base inside its own block."""

from __future__ import annotations

import io

import angr
import pytest

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.bootstrap import apply_x86_16_bootstrap
from inertia.frontend.x86_16.lift_86_16 import (
    Lifter86_16,  # noqa: F401 -- register the native lifter for standalone tests
)
from inertia.ir.register_frame_offset8616 import (
    FrameOffsetVerdict8616,
    RegisterFrameOffset8616,
    register_frame_offset_8616,
)
from inertia.ir.vex_import import build_x86_16_ir_function_artifact

pytestmark = pytest.mark.decompiler


def _lift_block(code: bytes):
    """Lift ``code`` as one function and return its entry block."""
    apply_x86_16_bootstrap()
    project = angr.Project(
        io.BytesIO(code),
        main_opts={
            "backend": "blob",
            "arch": Arch86_16(),
            "base_addr": 0x1000,
            "entry_point": 0x1000,
        },
    )
    cfg = project.analyses.CFGFast(normalize=True)
    artifact = build_x86_16_ir_function_artifact(project, cfg.functions[0x1000])
    return artifact.blocks[0]


#: ``push bp; mov bp,sp; mov [bp-0x10],0x1234; lea si,[bp-0x10]; lea di,[bp-0x14];
#: push ss; pop es; movsw; movsw; mov bx,[bp-0x14]; pop bp; ret``: two copies of one
#: word into the frame. The string instructions sit at 0x1010 and 0x1011.
_TWO_WORDS_INTO_THE_FRAME = bytes.fromhex("55 8b ec c7 46 f0 34 12 8d 76 f0 8d 7e ec 16 07 a5 a5 8b 5e ec 5d c3")


def test_index_registers_carry_their_lea_displacements_at_the_string_instruction() -> None:
    block = _lift_block(_TWO_WORDS_INTO_THE_FRAME)

    di = register_frame_offset_8616(block, 0x1010, "di")
    si = register_frame_offset_8616(block, 0x1010, "si")
    assert di == RegisterFrameOffset8616("di", 0x1010, FrameOffsetVerdict8616.PROVEN, -0x14)
    assert si.verdict is FrameOffsetVerdict8616.PROVEN and si.offset == -0x10
    assert di.to_dict() == {"register": "di", "instruction_addr": 0x1010, "verdict": "proven", "offset": -0x14}


def test_an_index_an_earlier_string_instruction_advanced_is_not_proven() -> None:
    """The advance reads the direction flag, so the second ``movsw`` keeps no proven displacement."""
    block = _lift_block(_TWO_WORDS_INTO_THE_FRAME)

    second = register_frame_offset_8616(block, 0x1011, "di")
    assert second.verdict is FrameOffsetVerdict8616.NOT_FRAME_RELATIVE and second.offset is None
    # ``si`` is only read by the first copy and moved by it as well.
    assert register_frame_offset_8616(block, 0x1011, "si").verdict is FrameOffsetVerdict8616.NOT_FRAME_RELATIVE


def test_a_register_without_a_frame_chain_is_a_typed_refusal() -> None:
    """A constant, the block's entry value and another instruction refuse by name."""
    # ``push bp; mov bp,sp; mov ax,0x1234; lea di,[bp-0x14]; push ss; pop es; movsw; ret``
    block = _lift_block(bytes.fromhex("55 8b ec b8 34 12 8d 7e ec 16 07 a5 c3"))

    assert register_frame_offset_8616(block, 0x100B, "ax").verdict is FrameOffsetVerdict8616.NOT_FRAME_RELATIVE
    assert register_frame_offset_8616(block, 0x100B, "cx").verdict is FrameOffsetVerdict8616.ENTRY_VALUE
    assert register_frame_offset_8616(block, 0x100B, "di").offset == -0x14
    assert register_frame_offset_8616(block, 0x2000, "di").verdict is FrameOffsetVerdict8616.NOT_IN_BLOCK


def test_a_rewritten_frame_base_between_the_lea_and_the_use_refuses() -> None:
    """``lea di,[bp-0x14]; mov bp,ax; movsw`` no longer addresses the frame the slots use."""
    # ``push bp; mov bp,sp; mov ax,0; lea di,[bp-0x14]; mov bp,ax; movsw; ret``
    block = _lift_block(bytes.fromhex("55 8b ec b8 00 00 8d 7e ec 8b e8 a5 c3"))

    verdict = register_frame_offset_8616(block, 0x100B, "di")
    assert verdict.verdict is FrameOffsetVerdict8616.FRAME_BASE_REWRITTEN and verdict.offset is None
