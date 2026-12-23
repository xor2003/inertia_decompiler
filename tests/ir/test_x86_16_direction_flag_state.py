"""The direction flag proven before an instruction from the rows of its own block."""

from __future__ import annotations

import io

import angr
import pytest

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.bootstrap import apply_x86_16_bootstrap
from inertia.frontend.x86_16.lift_86_16 import (
    Lifter86_16,  # noqa: F401 -- register the native lifter for standalone tests
)
from inertia.ir.direction_flag_state8616 import (
    DirectionFlagState8616,
    DirectionFlagVerdict8616,
    direction_flag_before_8616,
)
from inertia.ir.vex_import import build_x86_16_ir_function_artifact

pytestmark = pytest.mark.decompiler

#: ``push bp; mov bp,sp; <direction setup>; add ax,si; mov bx,[bp-0x14]; pop bp; ret``.
#: The ``add`` sits at 0x1004, the ``mov`` at 0x1006.
_PROLOGUE = "55 8b ec"
_CLD_THEN_ARITHMETIC = bytes.fromhex(_PROLOGUE + " fc" + " 03 c6 8b 5e ec 5d c3")
_STD_THEN_ARITHMETIC = bytes.fromhex(_PROLOGUE + " fd" + " 03 c6 8b 5e ec 5d c3")
#: ``push bp; mov bp,sp; add ax,si; mov bx,[bp-0x14]; pop bp; ret``: the arithmetic sits
#: at 0x1003 and the ``mov`` at 0x1005.
_ARITHMETIC_ONLY = bytes.fromhex(_PROLOGUE + " 03 c6 8b 5e ec 5d c3")
#: ``cld; std``: the later instruction wins.
_CLD_THEN_STD = bytes.fromhex(_PROLOGUE + " fc fd 8b 5e ec 5d c3")
#: ``cld; popf``: the popped word replaces the flag with a value the rows do not prove.
_CLD_THEN_POPF = bytes.fromhex(_PROLOGUE + " fc 9d 8b 5e ec 5d c3")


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


def test_a_direction_instruction_proves_the_flag_for_the_rest_of_its_block() -> None:
    block = _lift_block(_CLD_THEN_ARITHMETIC)

    at_add = direction_flag_before_8616(block, 0x1004)
    after_add = direction_flag_before_8616(block, 0x1006)
    assert at_add == DirectionFlagState8616(0x1004, DirectionFlagVerdict8616.CLEAR, 0)
    # A status-flag write keeps the direction bit, so the proof survives the arithmetic.
    assert after_add == DirectionFlagState8616(0x1006, DirectionFlagVerdict8616.CLEAR, 0)
    assert at_add.to_dict() == {"instruction_addr": 0x1004, "verdict": "clear", "value": 0}


def test_a_set_direction_is_proven_the_same_way_and_the_later_instruction_wins() -> None:
    block = _lift_block(_STD_THEN_ARITHMETIC)

    assert direction_flag_before_8616(block, 0x1006) == DirectionFlagState8616(
        0x1006, DirectionFlagVerdict8616.SET, 1,
    )
    assert direction_flag_before_8616(_lift_block(_CLD_THEN_STD), 0x1005).verdict is DirectionFlagVerdict8616.SET


def test_without_a_direction_instruction_the_flag_is_the_incoming_value() -> None:
    """Neither an untouched flag nor one an arithmetic write carried is proven."""
    block = _lift_block(_ARITHMETIC_ONLY)

    before_add = direction_flag_before_8616(block, 0x1003)
    after_add = direction_flag_before_8616(block, 0x1005)
    assert before_add == DirectionFlagState8616(0x1003, DirectionFlagVerdict8616.ENTRY_VALUE, None)
    assert after_add == DirectionFlagState8616(0x1005, DirectionFlagVerdict8616.ENTRY_VALUE, None)


def test_a_popped_flags_word_leaves_the_direction_unproven() -> None:
    block = _lift_block(_CLD_THEN_POPF)

    state = direction_flag_before_8616(block, 0x1005)
    assert state == DirectionFlagState8616(0x1005, DirectionFlagVerdict8616.REWRITTEN, None)


def test_an_instruction_outside_the_block_is_a_typed_refusal() -> None:
    state = direction_flag_before_8616(_lift_block(_CLD_THEN_ARITHMETIC), 0x2000)
    assert state == DirectionFlagState8616(0x2000, DirectionFlagVerdict8616.NOT_IN_BLOCK, None)
