"""Existing native return expressions are not missing-value placeholders."""

from __future__ import annotations

from collections.abc import Callable

import pytest

import inertia.frontend.x86_16.decompiler_return_compat as compat
from tests.frontend.test_x86_16_smoketest import _project_from_bytes


def test_native_stack_return_is_not_replaced_by_c_inference(monkeypatch):
    # ENTER 2,0; MOV [BP-2],1; MOV AX,[BP-2]; LEAVE; RET.
    project = _project_from_bytes(bytes.fromhex("c8020000c746fe01008b46fec9c3"))
    inferred = []
    original = compat._infer_x86_16_c_return_value_from_ax_8616

    def observe(codegen):
        inferred.append(codegen)
        return original(codegen)

    monkeypatch.setattr(compat, "_infer_x86_16_c_return_value_from_ax_8616", observe)
    cfg = project.analyses.CFGFast(normalize=True)
    result = project.analyses.Decompiler(cfg.functions[0x1000], cfg=cfg)

    assert result.codegen is not None
    assert not inferred, "A present native return expression must survive compatibility rendering"


def _return_source(statements: list, reg_name: str) -> object:
    """Resolve the terminal source of one register before the last statement of a single block."""
    from types import SimpleNamespace

    from inertia.frontend.x86_16.arch_86_16 import Arch86_16
    from inertia.frontend.x86_16.decompiler_return_compat import _find_terminal_register_source_8616

    arch = Arch86_16()
    block = SimpleNamespace(statements=statements, addr=0x1000)
    codegen = SimpleNamespace(graph=SimpleNamespace(nodes=lambda: (block,)), arch=arch, function=SimpleNamespace(addr=0x1000))
    reg_offset, reg_size = arch.registers[reg_name]
    return _find_terminal_register_source_8616(codegen, statements[-1], block=block, reg_offset=reg_offset, reg_size=reg_size)


class _AilBlock8616:
    """Builders of the straight AIL block the native lifter emits for two-operand register instructions."""

    def __init__(self) -> None:
        from angr.ailment.expression import Load, StackBaseOffset
        from angr.sim_variable import SimStackVariable

        from inertia.frontend.x86_16.arch_86_16 import Arch86_16

        self.arch = Arch86_16()
        self.address: int = 0x1000
        self._atoms = iter(range(1, 1000))
        self._stack_load_type = Load
        self._stack_offset_type = StackBaseOffset
        self._stack_variable_type = SimStackVariable

    def _atom(self) -> int:
        return next(self._atoms)

    def word(self, name: str) -> object:
        from angr import ailment

        return ailment.Expr.Register(self._atom(), self.arch.registers[name][0], 16, reg_name=name, ins_addr=0x1000)

    def temporary(self) -> object:
        from angr import ailment

        return ailment.Expr.Tmp(self._atom(), self._atom(), 16)

    def add(self, left: object, right: object) -> object:
        from angr import ailment

        return ailment.Expr.BinaryOp(self._atom(), "Add", [left, right], False, bits=16, ins_addr=self.address)

    def stack_load(self, displacement: int) -> object:
        variable = self._stack_variable_type(displacement, 2, base="bp")
        address = self._stack_offset_type(self._atom(), 32, displacement, variable=variable)
        return self._stack_load_type(self._atom(), address, 2, endness="Iend_LE", ins_addr=self.address)

    def assign(self, dst: object, src: object) -> object:
        from angr import ailment

        return ailment.Stmt.Assignment(self._atom(), dst, src, ins_addr=self.address)

    def returning(self) -> object:
        from angr import ailment

        return ailment.Stmt.Return(self._atom(), None, ins_addr=self.address)

    def instruction(self, address: int) -> _AilBlock8616:
        """Name the machine address of the statements built next: two producers of one address tie and are refused."""
        self.address = address
        return self


def test_an_in_place_update_keeps_the_old_register_read_as_a_temporary() -> None:
    from angr import ailment

    block = _AilBlock8616()
    old_ax, bx_value, source = block.temporary(), block.temporary(), block.temporary()
    # add ax, bx; ret: the old ax is read through a temporary before the instruction rewrites the register.
    statements = [
        block.instruction(0x1000).assign(old_ax, block.word("ax")), block.assign(bx_value, block.word("bx")),
        block.assign(source, block.add(old_ax, bx_value)), block.assign(block.word("ax"), source),
        block.instruction(0x1002).returning(),
    ]
    resolved = _return_source(statements, "ax")

    # Resolved to the register, the leaf would name the written value at the return: it stays the temporary for SSA.
    assert isinstance(resolved, ailment.Expr.BinaryOp)
    assert isinstance(resolved.operands[0], ailment.Expr.Tmp) and resolved.operands[0].tmp_idx == old_ax.tmp_idx
    assert isinstance(resolved.operands[1], ailment.Expr.Register)
    assert resolved.operands[1].reg_offset == block.arch.registers["bx"][0]


def test_return_sources_that_keep_their_meaning_at_the_return_stay_inlined() -> None:
    from angr import ailment

    block = _AilBlock8616()
    low, high, source = block.temporary(), block.temporary(), block.temporary()
    # mov ax, [bp-2]; add ax, [bp-4]; ret: both operands are loads of the frame.
    from_loads = _return_source(
        [
            block.instruction(0x1000).assign(block.word("ax"), block.stack_load(-2)),
            block.instruction(0x1002).assign(low, block.word("ax")), block.assign(high, block.stack_load(-4)),
            block.assign(source, block.add(low, high)), block.assign(block.word("ax"), source), block.instruction(0x1004).returning(),
        ],
        "ax",
    )
    assert isinstance(from_loads, ailment.Expr.BinaryOp)
    assert all(isinstance(part, ailment.Expr.Load) for part in from_loads.operands)

    old_ax, cx_value, source = block.temporary(), block.temporary(), block.temporary()
    # mov ax, bx; add ax, cx; ret: the old ax has an earlier definition that keeps its meaning.
    from_copy = _return_source(
        [
            block.instruction(0x1000).assign(block.word("ax"), block.word("bx")),
            block.instruction(0x1002).assign(old_ax, block.word("ax")), block.assign(cx_value, block.word("cx")),
            block.assign(source, block.add(old_ax, cx_value)), block.assign(block.word("ax"), source), block.instruction(0x1004).returning(),
        ],
        "ax",
    )
    assert isinstance(from_copy, ailment.Expr.BinaryOp)
    # The leaves are copies of register reads: a copy keeps the offset and width, not the name.
    assert [(part.reg_offset, part.bits) for part in from_copy.operands] == [
        (block.arch.registers["bx"][0], 16), (block.arch.registers["cx"][0], 16),
    ]


_INT_MASK_8616 = 0xFFFFFFFF


def _as_int_8616(value: int) -> int:
    """Wrap a value to the 32-bit ``int`` of the host compiler that would run the expression."""
    value &= _INT_MASK_8616
    return value - 0x100000000 if value & 0x80000000 else value


_C_OPERATORS_8616: dict[str, Callable[[int, int], int]] = {
    "Add": lambda left, right: left + right,
    "Sub": lambda left, right: left - right,
    "Mul": lambda left, right: left * right,
    "And": lambda left, right: left & right,
    "Or": lambda left, right: left | right,
    "Xor": lambda left, right: left ^ right,
    "Shl": lambda left, right: left << right,
    "Shr": lambda left, right: (left & _INT_MASK_8616) >> right,
    "CmpLT": lambda left, right: left < right,
    "CmpLE": lambda left, right: left <= right,
    "CmpGT": lambda left, right: left > right,
    "CmpGE": lambda left, right: left >= right,
    "CmpEQ": lambda left, right: left == right,
    "CmpNE": lambda left, right: left != right,
}


def _evaluate_8616(node: object, registers: dict[str, int]) -> int:
    """Evaluate one integer C expression as a host compiler does: ``int`` is 32 bits, a cast reduces to its type."""
    from angr.analyses.decompiler.structured_codegen.c import (
        CBinaryOp,
        CConstant,
        CTypeCast,
        CUnaryOp,
        CVariable,
    )

    if isinstance(node, CTypeCast):
        value = _evaluate_8616(node.expr, registers)
        bits = node.dst_type.size
        value &= (1 << bits) - 1
        if node.dst_type.signed and value & (1 << (bits - 1)):
            value -= 1 << bits
        return value
    if isinstance(node, CConstant):
        assert isinstance(node.value, int)
        return node.value
    if isinstance(node, CVariable):
        name = getattr(node.variable, "name", None)
        if name not in registers:
            # A word lane is named after the 32-bit register that holds it: ``inertia_edx`` for DX.
            name = name.removeprefix("inertia_e") if isinstance(name, str) else None
        assert name in registers, (name, type(node.variable).__name__)
        return registers[name]
    if isinstance(node, CBinaryOp):
        result = _C_OPERATORS_8616[node.op](
            _evaluate_8616(node.lhs, registers), _evaluate_8616(node.rhs, registers)
        )
        return int(result) if node.op.startswith("Cmp") else _as_int_8616(result)
    if isinstance(node, CUnaryOp) and node.op == "Neg":
        return _as_int_8616(-_evaluate_8616(node.expr, registers))
    raise AssertionError(f"unexpected C node {type(node).__name__}")


@pytest.fixture(scope="module", name="add_adc_return")
def add_adc_return_fixture() -> object:
    """The return expression the decompiler builds for ADD AX,BX; ADC DX,CX; RET."""
    from angr.analyses.decompiler.structured_codegen.c import CReturn

    from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616

    project = _project_from_bytes(bytes.fromhex("01d811cac3"))
    cfg = project.analyses.CFGFast(normalize=True)
    dec = project.analyses.Decompiler(cfg.functions[0x1000], cfg=cfg)
    assert dec.codegen is not None
    returns = [
        node for node in _iter_c_nodes_deep_8616(dec.codegen.cfunc.statements) if isinstance(node, CReturn)
    ]
    assert len(returns) == 1
    return returns[0].retval


@pytest.mark.parametrize(
    ("lanes", "expected"),
    [
        # Each low sum wraps to 0 and carries into an odd high word: an unreduced low word would add a bit to it.
        ({"ax": 0x8000, "bx": 0x8000, "dx": 0x0001, "cx": 0x0000}, 0x00020000),
        ({"ax": 0xFFFF, "bx": 0x0001, "dx": 0x0001, "cx": 0x0000}, 0x00020000),
        ({"ax": 0xFFF0, "bx": 0x0010, "dx": 0x0003, "cx": 0x0000}, 0x00040000),
        ({"ax": 0x0001, "bx": 0x0002, "dx": 0x0000, "cx": 0x0000}, 0x00000003),
        ({"ax": 0xFFFF, "bx": 0xFFFF, "dx": 0xFFFF, "cx": 0xFFFF}, 0xFFFFFFFE),
        ({"ax": 0x0000, "bx": 0x0000, "dx": 0x0001, "cx": 0x0000}, 0x00010000),
    ],
)
def test_the_add_adc_fixture_return_evaluates_to_the_machine_result(
    add_adc_return: object, lanes: dict[str, int], expected: int,
) -> None:
    """Each updated register is read once, and a carry of the low word never reaches the high word."""
    assert _as_int_8616(_evaluate_8616(add_adc_return, lanes)) == _as_int_8616(expected)
