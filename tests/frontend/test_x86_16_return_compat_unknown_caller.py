"""ReturnMaker compatibility: unknown caller use is not "unused".

A function with a guessed prototype whose callers are unknown routes to the
reaching-definition arm. An arm that writes AX and reaches the return block
through a jump-only trampoline (a shared ``jmp epilogue``) keeps its return
value; an arm that never writes AX proves nothing. The routing variable holds
a three-valued verdict, which the compiled module must not collapse to bool.
"""
from __future__ import annotations

from itertools import count
from types import SimpleNamespace

import networkx as nx
from angr.ailment import Block
from angr.ailment.expression import Const, Register
from angr.ailment.statement import Assignment, Jump, Return
from angr.calling_conventions import SimRegArg
from angr.sim_type import SimTypeFunction, SimTypeShort

import inertia.frontend.x86_16.decompiler_return_compat as compat
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.simos_86_16 import SimCC8616MSCsmall

ARM, TRAMPOLINE, EXIT = 0x22C5, 0x22C8, 0x2300


def _world(*, arm_writes_ax: bool = True) -> tuple[SimpleNamespace, SimpleNamespace, Block, Return]:
    """One arm reaching the return block through a jump-only trampoline block."""
    arch = Arch86_16()
    atoms = count()
    function = SimpleNamespace(
        addr=0x2291,
        info={},
        is_prototype_guessed=True,
        prototype=SimTypeFunction([], SimTypeShort()).with_arch(arch),
        calling_convention=SimCC8616MSCsmall(arch),
    )
    owner = SimpleNamespace(arch=arch, function=function, _next_atom=lambda: next(atoms))
    ax = arch.registers["ax"]
    arm_statements: list[object] = []
    if arm_writes_ax:
        arm_statements.append(
            Assignment(
                next(atoms),
                Register(next(atoms), ax[0], 16, reg_name="ax"),
                Const(next(atoms), 1, 16),
                ins_addr=ARM,
            )
        )
    arm_statements.append(Jump(next(atoms), Const(next(atoms), TRAMPOLINE, 32), ins_addr=ARM))
    arm = Block(next(atoms), ARM, arm_statements)
    trampoline = Block(
        next(atoms), TRAMPOLINE,
        [Jump(next(atoms), Const(next(atoms), EXIT, 32), ins_addr=TRAMPOLINE)],
    )
    ret = Return(next(atoms), [], ins_addr=EXIT)
    exit_block = Block(next(atoms), EXIT, [ret])
    graph = nx.DiGraph()
    graph.add_edge(arm, trampoline)
    graph.add_edge(trampoline, exit_block)
    owner.graph = graph
    return owner, function, exit_block, ret


def test_unknown_caller_use_keeps_a_trampoline_return_value() -> None:
    """Unknown caller use routes to the reaching arm, never to the unused arm."""
    owner, function, exit_block, ret = _world()
    assert compat._return_compat_function_caller_return_use_8616(function) is None
    assert function.calling_convention.return_val(function.prototype.returnty) == SimRegArg("ax", 2)

    handled = compat._empty_ret_exprs_arm_8616(
        owner, 0, ret, exit_block, function, function.prototype, function.calling_convention,
    )

    assert handled is not None and handled is not ret
    assert len(handled.ret_exprs) == 1
    assert handled.ret_exprs[0].reg_offset == owner.arch.registers["ax"][0]
    assert handled.ret_exprs[0].bits == 16


def test_reaching_arm_needs_a_reaching_ax_write() -> None:
    """The unknown-caller arm attaches AX only when a predecessor path proves the write."""
    owner, function, exit_block, ret = _world()
    cc = function.calling_convention
    proven = compat._guessed_unknown_caller_ret_stmt_8616(
        owner, ret, exit_block, function, function.prototype, cc,
    )
    assert proven is not None and len(proven.ret_exprs) == 1

    owner, function, exit_block, ret = _world(arm_writes_ax=False)
    assert compat._return_compat_function_caller_return_use_8616(function) is None
    assert compat._guessed_unknown_caller_ret_stmt_8616(
        owner, ret, exit_block, function, function.prototype, cc,
    ) is None
