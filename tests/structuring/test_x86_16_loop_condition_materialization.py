"""Focused tests for typed loop continuation materialization."""

from collections.abc import Callable
from dataclasses import replace
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CBreak,
    CConstant,
    CDirtyExpression,
    CForLoop,
    CIfBreak,
    CIfElse,
    CReturn,
    CStatements,
    CVariable,
    CWhileLoop,
)
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.ir.condition_ir import (
    ConditionIR,
    ConditionRegisterBindingIR,
    ConditionRegisterUpdateIR,
)
from inertia.ir.core import IRBinaryValue, IRValue, MemSpace
from inertia.structuring.condition_evidence_closure import classify_condition_evidence_closure_8616
from inertia.structuring.loop_condition_materialization import (
    LoopContinuationEdge8616,
    bind_rebuilt_loop_guard_8616,
    emitted_loop_is_held_8616,
    materialize_typed_loop_continuation_conditions_8616,
)


class _Codegen:
    """Minimal angr structured-C codegen fixture."""

    def __init__(self) -> None:
        self._next_idx = 0
        self.project = SimpleNamespace(arch=Arch86_16())
        self.cstyle_null_cmp = False

    def next_idx(self, _name: str) -> int:
        """Return one deterministic structured-C node index."""
        self._next_idx += 1
        return self._next_idx
    def next_node_idx(self) -> int:
        return self.next_idx("")
    def next_ident(self, name: str) -> str:
        return name


def _loop_fixture() -> tuple[_Codegen, CForLoop, CStatements, ConditionIR]:
    """Build one loop whose JCC fallthrough edge is the continuation."""
    codegen = _Codegen()
    value_type = SimTypeShort(True).with_arch(codegen.project.arch)
    condition = CBinaryOp(
        "CmpGE",
        CConstant(1, value_type, codegen=codegen),
        CConstant(4, value_type, codegen=codegen),
        codegen=codegen,
        tags={"ins_addr": 0x10126, "vex_block_addr": 0x10120},
    )
    loop = CForLoop(
        None,
        condition,
        None,
        CStatements([], codegen=codegen),
        codegen=codegen,
    )
    root = CStatements([loop], codegen=codegen)
    typed = ConditionIR(
        op="sge",
        lhs=1,
        rhs=4,
        src_insn=0x10126,
        block_addr=0x10120,
        taken_target=0x1012B,
        fallthrough_target=0x10128,
    )
    return codegen, loop, root, typed


def test_materializes_inverted_fallthrough_loop_continuation() -> None:
    """The loop guard must use the edge that returns to the condition block."""
    codegen, loop, root, typed = _loop_fixture()
    successors = {0x10128: (0x10093,), 0x10093: (0x10120,), 0x1012B: ()}

    def lower_condition(_condition: ConditionIR) -> CBinaryOp:
        return CBinaryOp(
            "CmpGE",
            CConstant(1, SimTypeShort(True), codegen=codegen),
            CConstant(4, SimTypeShort(True), codegen=codegen),
            codegen=codegen,
        )

    stats = materialize_typed_loop_continuation_conditions_8616(
        root,
        codegen,
        (typed,),
        successors,
        lower_condition,
    )

    assert stats.raw_fact_count == 1
    assert stats.normalized_fact_count == 1
    assert stats.classified_fact_count == 1
    assert stats.materialized_count == 1
    assert stats.failure_count == 0
    assert stats.changed_count == 1
    assert isinstance(loop.condition, CBinaryOp)
    assert loop.condition.op == "CmpLT"
    assert loop.condition.tags["inertia_typed_loop_condition_key_8616"] == (0x10126, 0x10120)
    assert loop.condition.tags["inertia_typed_loop_continuation_edge_8616"] == "fallthrough"

    repeated = materialize_typed_loop_continuation_conditions_8616(
        root,
        codegen,
        (typed,),
        successors,
        lower_condition,
    )
    assert repeated.materialized_count == 1
    assert repeated.changed_count == 0


def test_materializes_bound_word_update_before_high_byte_loop_condition() -> None:
    """A projected byte guard must retain its Alias-proven word update."""
    codegen = _Codegen()
    value_type = SimTypeShort(False).with_arch(codegen.project.arch)
    bx_offset, bx_size = codegen.project.arch.registers["bx"]
    prior = CVariable(
        SimRegisterVariable(bx_offset, bx_size, ident="ir_5", region=0x1000, name="bx"),
        variable_type=value_type,
        codegen=codegen,
    )
    initialized = CVariable(
        SimRegisterVariable(bx_offset, bx_size, ident="ir_6", region=0x1000, name="bx"),
        variable_type=value_type,
        codegen=codegen,
    )
    initializer = CAssignment(
        initialized,
        CBinaryOp("Xor", prior, prior, codegen=codegen),
        codegen=codegen,
        tags={"ins_addr": 0x1000, "vex_block_addr": 0x1000},
    )
    current = CBinaryOp(
        "CmpLT",
        CVariable(
            SimRegisterVariable(bx_offset + 1, 1, ident="bh", region=0x1000, name="bh"),
            codegen=codegen,
        ),
        CConstant(0x40, value_type, codegen=codegen),
        codegen=codegen,
        tags={"ins_addr": 0x1012, "vex_block_addr": 0x100D},
    )
    body = CStatements([], codegen=codegen, tags={"vex_block_addr": 0x0FFE})
    loop = CForLoop(None, current, None, body, codegen=codegen)
    later_use = CVariable(
        SimRegisterVariable(bx_offset, bx_size, ident="ir_6", region=0x1000, name="bx"),
        variable_type=value_type,
        codegen=codegen,
    )
    later_return = CReturn(later_use, codegen=codegen)
    root = CStatements([initializer, loop, later_return], codegen=codegen)
    target = IRValue(MemSpace.REG, name="bx", size=2)
    stride = IRValue(MemSpace.CONST, const=0x16C, size=2)
    update = ConditionRegisterUpdateIR(0x100D, "bx", "add", stride)
    projected = IRBinaryValue(
        "and",
        IRBinaryValue(
            "shr",
            IRBinaryValue("add", target, stride, size=2),
            IRValue(MemSpace.CONST, const=8, size=2),
            size=2,
        ),
        IRValue(MemSpace.CONST, const=0xFF, size=2),
        size=1,
    )
    typed = ConditionIR(
        op="ult",
        lhs=IRValue(MemSpace.REG, name="bh", size=1),
        rhs=IRValue(MemSpace.CONST, const=0x40, size=1),
        width_bits=8,
        src_insn=0x1012,
        block_addr=0x100D,
        producer_insn=0x100F,
        taken_target=0x0FFE,
        fallthrough_target=0x1014,
        register_bindings=(ConditionRegisterBindingIR("bh", projected, update),),
    )

    def lower_condition(lowered: ConditionIR) -> CBinaryOp:
        binding = lowered.register_bindings[0].value
        assert isinstance(binding, IRBinaryValue)
        assert isinstance(binding.lhs, IRBinaryValue)
        assert isinstance(binding.lhs.lhs, IRValue)
        register = CVariable(
            SimRegisterVariable(bx_offset, bx_size, ident="anonymous", region=0x1000, name="bx"),
            codegen=codegen,
        )
        return CBinaryOp(
            "CmpLT",
            CBinaryOp(
                "And",
                CBinaryOp(
                    "Shr",
                    register,
                    CConstant(8, value_type, codegen=codegen),
                    codegen=codegen,
                ),
                CConstant(0xFF, value_type, codegen=codegen),
                codegen=codegen,
            ),
            CConstant(0x40, value_type, codegen=codegen),
            codegen=codegen,
        )

    stats = materialize_typed_loop_continuation_conditions_8616(
        root,
        codegen,
        (typed,),
        {0x0FFE: (0x100D,), 0x1014: ()},
        lower_condition,
    )

    assert stats.counter_update_materialized_count == 1
    assert isinstance(initializer.rhs, CConstant)
    assert initializer.rhs.value == 0
    assert len(body.statements) == 1
    materialized_update = body.statements[0]
    assert isinstance(materialized_update, CAssignment)
    assert materialized_update.lhs.variable.ident == "inertia-register-bx"
    assert isinstance(materialized_update.rhs, CBinaryOp)
    assert materialized_update.rhs.op == "Add"
    assert materialized_update.rhs.rhs.value == 0x16C
    assert isinstance(loop.condition, CBinaryOp)
    projected_register = loop.condition.lhs.lhs.lhs
    assert isinstance(projected_register, CVariable)
    assert projected_register.variable.ident == "inertia-register-bx"
    assert isinstance(later_return.retval, CVariable)
    assert later_return.retval.variable.ident == "inertia-register-bx"


def test_refuses_ambiguous_loop_continuation_polarity() -> None:
    """No condition is replaced when both JCC edges can return to the header."""
    codegen, loop, root, typed = _loop_fixture()
    original = loop.condition
    successors = {
        0x10128: (0x10120,),
        0x1012B: (0x10120,),
    }

    stats = materialize_typed_loop_continuation_conditions_8616(
        root,
        codegen,
        (typed,),
        successors,
        lambda _condition: None,
    )

    assert stats.raw_fact_count == 1
    assert stats.normalized_fact_count == 1
    assert stats.classified_fact_count == 0
    assert stats.materialized_count == 0
    assert stats.failure_count == 1
    assert stats.changed is False
    assert loop.condition is original
    assert loop.condition.tags.get("inertia_typed_loop_condition_bound_8616") is not True


def test_linear_jump_trampoline_preserves_nested_loop_edge_ownership() -> None:
    """A jump-only latch block must retain the inner loop's continuation edge."""
    codegen, loop, root, typed = _loop_fixture()
    loop.body.tags = {"vex_block_addr": 0x10100}
    successors = {
        0x10128: (0x10100,),
        0x10100: (0x10120,),
        0x1012B: (0x10080,),
        0x10080: (0x10090, 0x100A0),
    }

    def lower_condition(_condition: ConditionIR) -> CBinaryOp:
        return CBinaryOp(
            "CmpGE",
            CConstant(1, SimTypeShort(True), codegen=codegen),
            CConstant(4, SimTypeShort(True), codegen=codegen),
            codegen=codegen,
        )

    stats = materialize_typed_loop_continuation_conditions_8616(
        root,
        codegen,
        (typed,),
        successors,
        lower_condition,
    )

    assert stats.classified_fact_count == 1
    assert stats.materialized_count == 1
    assert stats.failure_count == 0
    assert isinstance(loop.condition, CBinaryOp)
    assert loop.condition.op == "CmpLT"
    assert loop.condition.tags["inertia_typed_loop_continuation_edge_8616"] == "fallthrough"


def test_nested_loop_uses_structured_body_ownership_when_both_edges_return() -> None:
    """An outer-loop re-entry must not make an inner-loop edge ambiguous."""
    codegen, loop, root, typed = _loop_fixture()
    loop.body.tags = {"vex_block_addr": 0x1012B}
    successors = {
        0x10128: (0x10080,),
        0x10080: (0x10120,),
        0x1012B: (0x10120,),
    }

    def lower_condition(_condition: ConditionIR) -> CBinaryOp:
        return CBinaryOp(
            "CmpGE",
            CConstant(1, SimTypeShort(True), codegen=codegen),
            CConstant(4, SimTypeShort(True), codegen=codegen),
            codegen=codegen,
        )

    stats = materialize_typed_loop_continuation_conditions_8616(
        root,
        codegen,
        (typed,),
        successors,
        lower_condition,
    )

    assert stats.classified_fact_count == 1
    assert stats.materialized_count == 1
    assert stats.failure_count == 0
    assert isinstance(loop.condition, CBinaryOp)
    assert loop.condition.op == "CmpGE"
    assert loop.condition.tags["inertia_typed_loop_continuation_edge_8616"] == "taken"


def test_composite_loop_exit_owns_root_loop_condition_fact() -> None:
    """A proven condition-chain exit must consume its root JCC before it becomes a break."""
    codegen, loop, root, typed = _loop_fixture()
    original = loop.condition
    composite = CBinaryOp(
        "CmpGT",
        CConstant(5, SimTypeShort(True), codegen=codegen),
        CConstant(4, SimTypeShort(True), codegen=codegen),
        codegen=codegen,
        tags={
            "ins_addr": 0x10126,
            "vex_block_addr": 0x10120,
            "inertia_structuring_shared_body_condition_chain_materialized_8616": True,
            "inertia_structuring_shared_body_target_8616": 0x1012B,
        },
    )
    guard = CIfElse(
        [
            (
                composite,
                CStatements([CReturn(None, codegen=codegen)], codegen=codegen),
            )
        ],
        codegen=codegen,
    )
    loop.body = CStatements([guard], codegen=codegen)

    stats = materialize_typed_loop_continuation_conditions_8616(
        root,
        codegen,
        (typed,),
        {0x10128: (0x10120,), 0x1012B: ()},
        lambda _condition: (_ for _ in ()).throw(
            AssertionError("body-owned condition was lowered twice")
        ),
    )

    assert stats.raw_fact_count == 1
    assert stats.normalized_fact_count == 1
    assert stats.classified_fact_count == 1
    assert stats.materialized_count == 1
    assert stats.failure_count == 0
    assert stats.changed_count == 0
    assert stats.composite_loop_exit_owned_count == 1
    assert loop.condition is original


def test_nested_composite_exit_does_not_own_outer_loop_condition() -> None:
    """A nested loop's condition chain must not consume the outer loop's header fact."""
    codegen, loop, root, typed = _loop_fixture()
    original_outer_condition = loop.condition
    composite = CBinaryOp(
        "CmpGT",
        CConstant(5, SimTypeShort(True), codegen=codegen),
        CConstant(4, SimTypeShort(True), codegen=codegen),
        codegen=codegen,
        tags={
            "ins_addr": 0x10126,
            "vex_block_addr": 0x10120,
            "inertia_structuring_shared_body_condition_chain_materialized_8616": True,
            "inertia_structuring_shared_body_target_8616": 0x1012B,
        },
    )
    nested_guard = CIfElse(
        [(composite, CStatements([CReturn(None, codegen=codegen)], codegen=codegen))],
        codegen=codegen,
    )
    nested_loop = CForLoop(
        None,
        CConstant(1, SimTypeShort(True), codegen=codegen),
        None,
        CStatements([nested_guard], codegen=codegen),
        codegen=codegen,
    )
    loop.body = CStatements([nested_loop], codegen=codegen)

    stats = materialize_typed_loop_continuation_conditions_8616(
        root,
        codegen,
        (typed,),
        {0x10128: (0x10120,), 0x1012B: ()},
        lambda _condition: CBinaryOp(
            "CmpGE",
            CConstant(1, SimTypeShort(True), codegen=codegen),
            CConstant(4, SimTypeShort(True), codegen=codegen),
            codegen=codegen,
        ),
    )

    assert stats.composite_loop_exit_owned_count == 1
    assert stats.changed_count == 1
    assert loop.condition is not original_outer_condition


def test_ifbreak_projection_retains_composite_loop_exit_ownership() -> None:
    """Converting the proven exit to CIfBreak must preserve root-JCC ownership."""
    codegen, loop, root, typed = _loop_fixture()
    original = loop.condition
    composite = CBinaryOp(
        "CmpGT",
        CConstant(5, SimTypeShort(True), codegen=codegen),
        CConstant(4, SimTypeShort(True), codegen=codegen),
        codegen=codegen,
        tags={
            "ins_addr": 0x10126,
            "vex_block_addr": 0x10120,
            "inertia_structuring_shared_body_condition_chain_materialized_8616": True,
            "inertia_structuring_shared_body_target_8616": 0x1012B,
        },
    )
    loop.body = CStatements([CIfBreak(composite, codegen=codegen)], codegen=codegen)

    stats = materialize_typed_loop_continuation_conditions_8616(
        root,
        codegen,
        (typed,),
        {0x10128: (0x10120,), 0x1012B: ()},
        lambda _condition: (_ for _ in ()).throw(
            AssertionError("projected body-owned condition was lowered twice")
        ),
    )

    assert stats.composite_loop_exit_owned_count == 1
    assert stats.changed_count == 0
    assert loop.condition is original


def test_reentering_composite_target_does_not_own_loop_exit() -> None:
    """A shared target that reaches the loop header is not a loop exit."""
    codegen, loop, root, typed = _loop_fixture()
    composite = CBinaryOp(
        "CmpGT",
        CConstant(5, SimTypeShort(True), codegen=codegen),
        CConstant(4, SimTypeShort(True), codegen=codegen),
        codegen=codegen,
        tags={
            "ins_addr": 0x10126,
            "vex_block_addr": 0x10120,
            "inertia_structuring_shared_body_condition_chain_materialized_8616": True,
            "inertia_structuring_shared_body_target_8616": 0x10128,
        },
    )
    loop.body = CStatements(
        [
            CIfElse(
                [(composite, CStatements([], codegen=codegen))],
                codegen=codegen,
            )
        ],
        codegen=codegen,
    )

    stats = materialize_typed_loop_continuation_conditions_8616(
        root,
        codegen,
        (typed,),
        {0x10128: (0x10120,), 0x1012B: ()},
        lambda _condition: CBinaryOp(
            "CmpGE",
            CConstant(1, SimTypeShort(True), codegen=codegen),
            CConstant(4, SimTypeShort(True), codegen=codegen),
            codegen=codegen,
        ),
    )

    assert stats.composite_loop_exit_owned_count == 0
    assert stats.changed_count == 1


def test_plain_loop_binds_dirty_counter_read_for_nonunit_stride() -> None:
    """A typed loop binds its exact dirty register read for stride two."""
    codegen = _Codegen()
    value_type = SimTypeShort(False).with_arch(codegen.project.arch)
    counter_variable = SimRegisterVariable(
        4,
        2,
        ident="inertia-register-cx",
        region=0x1106F,
        name="cx",
    )
    counter = CVariable(counter_variable, variable_type=value_type, codegen=codegen)
    decrement = CAssignment(
        counter,
        CBinaryOp(
            "Sub",
            CDirtyExpression(SimpleNamespace(varid=1), codegen=codegen),
            CConstant(2, value_type, codegen=codegen),
            codegen=codegen,
        ),
        codegen=codegen,
        tags={"ins_addr": 0x1107C, "vex_block_addr": 0x1107B},
    )
    body = CStatements([decrement], codegen=codegen, tags={"vex_block_addr": 0x1107B})
    loop = CForLoop(None, counter, None, body, codegen=codegen)
    root = CStatements([loop], codegen=codegen)
    typed = ConditionIR(
        op="nonzero",
        lhs=IRValue(MemSpace.REG, name="cx", size=2),
        source=("loop",),
        src_insn=0x1107C,
        block_addr=0x1107B,
        taken_target=0x1107B,
        fallthrough_target=0x1107E,
    )

    stats = materialize_typed_loop_continuation_conditions_8616(
        root,
        codegen,
        (typed,),
        {0x1107B: (0x1107B, 0x1107E), 0x1107E: ()},
        lambda _condition: CBinaryOp(
            "CmpNE",
            counter,
            CConstant(0, value_type, codegen=codegen),
            codegen=codegen,
        ),
    )

    assert stats.counter_update_materialized_count == 1
    assert isinstance(decrement.rhs, CBinaryOp)
    assert isinstance(decrement.rhs.lhs, CVariable)
    assert decrement.rhs.lhs.variable.ident == "inertia-register-cx"


_PRETEST_BLOCK = 0x10120  # ``cmp i, 4`` at +4, its JCC at +6
_PRETEST_BODY = 0x10128  # JCC fallthrough: the loop body
_PRETEST_EXIT = 0x1012B  # JCC taken: leaves the loop
_PRETEST_LATCH = 0x10093  # body tail returning to the condition block


def _pretest_statement(codegen: _Codegen, *, ins_addr: int, block_addr: int = _PRETEST_BLOCK) -> CAssignment:
    """Build one assignment produced by the instruction at ``ins_addr`` in ``block_addr``."""
    value_type = SimTypeShort(True).with_arch(codegen.project.arch)
    return CAssignment(
        CVariable(SimRegisterVariable(0, 2, ident="flags", region=0x1000, name="flags"), value_type, codegen=codegen),
        CConstant(0, value_type, codegen=codegen),
        codegen=codegen,
        tags={"ins_addr": ins_addr, "vex_block_addr": block_addr},
    )


def _pretest_loop_fixture(*, before: tuple[int, ...] = ()) -> tuple[_Codegen, CWhileLoop, CStatements, ConditionIR]:
    """Build ``while (1) { *before; if (i >= 4) break; }`` over one typed condition.

    ``before`` lists the producer addresses of condition-block assignments.
    """
    codegen = _Codegen()
    value_type = SimTypeShort(True).with_arch(codegen.project.arch)
    effects = tuple(_pretest_statement(codegen, ins_addr=ins_addr) for ins_addr in before)
    guard = CIfBreak(
        CBinaryOp(
            "CmpGE",
            CConstant(1, value_type, codegen=codegen),
            CConstant(4, value_type, codegen=codegen),
            codegen=codegen,
            tags={"ins_addr": 0x10126, "vex_block_addr": _PRETEST_BLOCK},
        ),
        codegen=codegen,
    )
    loop = CWhileLoop(
        CConstant(1, value_type, codegen=codegen),
        CStatements([*effects, guard], codegen=codegen),
        codegen=codegen,
    )
    root = CStatements([loop], codegen=codegen)
    typed = ConditionIR(
        op="sge",
        lhs=1,
        rhs=4,
        src_insn=0x10126,
        block_addr=_PRETEST_BLOCK,
        producer_insn=0x10124,
        taken_target=_PRETEST_EXIT,
        fallthrough_target=_PRETEST_BODY,
    )
    return codegen, loop, root, typed


def _pretest_successors() -> dict[int, tuple[int, ...]]:
    """The body entry returns to the condition block; the taken edge leaves the loop."""
    return {
        _PRETEST_BLOCK: (_PRETEST_EXIT, _PRETEST_BODY),
        _PRETEST_BODY: (_PRETEST_LATCH,),
        _PRETEST_LATCH: (_PRETEST_BLOCK,),
        _PRETEST_EXIT: (),
    }


def _lower_pretest_condition(codegen: _Codegen) -> Callable[[ConditionIR], CBinaryOp]:
    """Lower the typed condition exactly as the fixture guard renders it."""
    value_type = SimTypeShort(True).with_arch(codegen.project.arch)
    return lambda _condition: CBinaryOp(
        "CmpGE",
        CConstant(1, value_type, codegen=codegen),
        CConstant(4, value_type, codegen=codegen),
        codegen=codegen,
    )


def test_leading_pretest_guard_is_consumed_into_the_header() -> None:
    """A constant-guard loop carries its typed condition once: in the header."""
    codegen, loop, root, typed = _pretest_loop_fixture(before=())

    stats = materialize_typed_loop_continuation_conditions_8616(
        root, codegen, (typed,), _pretest_successors(), _lower_pretest_condition(codegen),
    )

    assert stats.materialized_count == 1
    assert stats.failure_count == 0
    assert isinstance(loop.condition, CBinaryOp)
    assert loop.condition.op == "CmpLT"
    assert not any(isinstance(statement, CIfBreak) for statement in loop.body.statements)


@pytest.mark.parametrize("wrapped", [False, True])
def test_pretest_guard_behind_its_producer_effects_is_consumed_into_the_header(wrapped: bool) -> None:
    """The compare's own flag effects precede its guard; both belong to the pretest."""
    codegen, loop, root, typed = _pretest_loop_fixture(before=(0x10124, 0x10124))
    effects = tuple(loop.body.statements[:2])
    if wrapped:
        # The structurer may group the effects in a nested statement block.
        loop.body = CStatements(
            [CStatements(list(loop.body.statements[:-1]), codegen=codegen), loop.body.statements[-1]],
            codegen=codegen,
        )
        root = CStatements([loop], codegen=codegen)

    stats = materialize_typed_loop_continuation_conditions_8616(
        root, codegen, (typed,), _pretest_successors(), _lower_pretest_condition(codegen),
    )

    assert stats.materialized_count == 1
    assert stats.failure_count == 0
    assert isinstance(loop.condition, CBinaryOp)
    assert loop.condition.op == "CmpLT"
    assert not any(isinstance(statement, CIfBreak) for statement in loop.body.statements)
    flattened = [
        inner
        for statement in loop.body.statements
        for inner in (statement.statements if isinstance(statement, CStatements) else (statement,))
    ]
    assert all(any(statement is effect for statement in flattened) for effect in effects)


def test_exit_assignment_and_reentry_tags_do_not_hide_a_body_guard() -> None:
    """Duplicating the pretest into the header would skip a live exit value."""
    codegen, loop, root, typed = _pretest_loop_fixture()
    condition = loop.body.statements[0].condition
    returned = _pretest_statement(codegen, ins_addr=_PRETEST_EXIT, block_addr=_PRETEST_EXIT)
    step = _pretest_statement(codegen, ins_addr=_PRETEST_BODY, block_addr=_PRETEST_BODY)
    guard = CIfElse(
        [(condition, CStatements([returned, CBreak(codegen=codegen)], codegen=codegen))],
        else_node=CStatements([step], codegen=codegen),
        codegen=codegen,
    )
    loop.body.statements = [guard]
    stats = materialize_typed_loop_continuation_conditions_8616(
        root, codegen, (typed,), _pretest_successors(), _lower_pretest_condition(codegen),
    )
    assert stats.normalized_fact_count == stats.failure_count == 1
    assert stats.classified_fact_count == stats.materialized_count == 0
    assert isinstance(loop.condition, CConstant)
    assert loop.body.statements == [guard]
    exit_arm = guard.condition_and_nodes[0][1]
    assert isinstance(exit_arm, CStatements)
    assert exit_arm.statements[0] is returned


def test_a_body_assignment_alone_cannot_claim_the_guard_identity() -> None:
    """Only a conditional with matching provenance is a second branch."""
    from inertia.structuring.loop_condition_ownership import body_keeps_tagged_branch_8616

    codegen, loop, _root, typed = _pretest_loop_fixture()
    assert typed.src_insn is not None and typed.block_addr is not None
    effect = _pretest_statement(codegen, ins_addr=typed.src_insn)
    guard = CIfElse([(loop.condition, CStatements([effect], codegen=codegen))], codegen=codegen)
    assert not body_keeps_tagged_branch_8616(guard, (typed.src_insn, typed.block_addr))


def test_pretest_guard_behind_another_instruction_keeps_the_body_guard() -> None:
    """An earlier instruction of the block may define the operands: no header copy."""
    codegen, loop, root, typed = _pretest_loop_fixture(before=(0x10122,))
    lowered = []

    def _record_lowering(condition: ConditionIR) -> CBinaryOp:
        lowered.append(condition)
        return _lower_pretest_condition(codegen)(condition)

    stats = materialize_typed_loop_continuation_conditions_8616(
        root, codegen, (typed,), _pretest_successors(), _record_lowering,
    )

    # The body branch keeps the only surface; the fact stays an unmaterialized
    # loop guard, exactly like any other refusal of this pass.
    assert stats.normalized_fact_count == 1
    assert stats.classified_fact_count == 0
    assert stats.materialized_count == 0
    assert stats.failure_count == 1
    assert lowered == []
    assert isinstance(loop.condition, CConstant)
    assert any(isinstance(statement, CIfBreak) for statement in loop.body.statements)


_INNER_BLOCK = 0x20020  # ``cmp j, 4`` at +4, its JCC at +6
_INNER_BODY = 0x20028  # JCC taken: the loop body
_INNER_EXIT = 0x2002B  # JCC fallthrough: back to the enclosing loop's latch


def _lower_by_operator(codegen: _Codegen) -> Callable[[ConditionIR], CBinaryOp]:
    """Lower a typed comparison to the same C comparison."""
    value_type = SimTypeShort(True).with_arch(codegen.project.arch)
    return lambda condition: CBinaryOp(
        {"slt": "CmpLT"}.get(condition.op, "CmpGE"),
        CConstant(condition.lhs, value_type, codegen=codegen),
        CConstant(condition.rhs, value_type, codegen=codegen),
        codegen=codegen,
    )


def test_constant_guard_with_foreign_tags_keeps_its_body_condition() -> None:
    """A constant guard evaluates no JCC.

    Whatever instruction addresses an earlier pass left on the literal, the
    loop owns only the typed condition of its own body guard.
    """
    codegen, loop, _root, typed = _pretest_loop_fixture(before=(0x10124, 0x10124))
    value_type = SimTypeShort(True).with_arch(codegen.project.arch)
    outer_block, outer_jcc = 0x10100, 0x10106
    foreign = ConditionIR(
        op="slt",
        lhs=0,
        rhs=3,
        src_insn=outer_jcc,
        block_addr=outer_block,
        producer_insn=outer_block,
        taken_target=_PRETEST_BLOCK,
        fallthrough_target=0x10108,
    )
    loop.condition = CConstant(
        1,
        value_type,
        codegen=codegen,
        tags={"ins_addr": outer_jcc, "vex_block_addr": outer_block},
    )
    root = CStatements([loop], codegen=codegen)

    stats = materialize_typed_loop_continuation_conditions_8616(
        root, codegen, (typed, foreign), _pretest_successors(), _lower_by_operator(codegen),
    )

    assert stats.raw_fact_count == 1
    assert stats.materialized_count == 1
    assert stats.failure_count == 0
    assert isinstance(loop.condition, CBinaryOp)
    assert loop.condition.tags["inertia_typed_loop_condition_key_8616"] == (0x10126, _PRETEST_BLOCK)
    assert not any(isinstance(statement, CIfBreak) for statement in loop.body.statements)


def test_shared_constant_guard_keeps_the_inner_loop_unbound() -> None:
    """angr renders every ``while (1)`` of a function with one shared constant object.

    The enclosing loop binds its condition first; a binding marker written on
    that shared object named the enclosing JCC as the inner loop's condition
    and put one JCC on two loop guards. The inner loop's exit re-enters its
    own test through the enclosing loop, so its body guard stays the only
    surface of its own JCC.
    """
    codegen, outer, _root, outer_typed = _pretest_loop_fixture(before=(0x10124, 0x10124))
    value_type = SimTypeShort(True).with_arch(codegen.project.arch)
    shared = outer.condition
    inner_typed = ConditionIR(
        op="slt",
        lhs=1,
        rhs=4,
        src_insn=_INNER_BLOCK + 6,
        block_addr=_INNER_BLOCK,
        producer_insn=_INNER_BLOCK + 4,
        taken_target=_INNER_BODY,
        fallthrough_target=_INNER_EXIT,
    )
    inner_guard = CIfBreak(
        CBinaryOp(
            "CmpGE",
            CConstant(1, value_type, codegen=codegen),
            CConstant(4, value_type, codegen=codegen),
            codegen=codegen,
            tags={"ins_addr": _INNER_BLOCK + 6, "vex_block_addr": _INNER_BLOCK},
        ),
        codegen=codegen,
    )
    inner = CWhileLoop(
        shared,
        CStatements(
            [
                _pretest_statement(codegen, ins_addr=_INNER_BLOCK + 4, block_addr=_INNER_BLOCK),
                _pretest_statement(codegen, ins_addr=_INNER_BLOCK + 5, block_addr=_INNER_BLOCK),
                inner_guard,
                _pretest_statement(codegen, ins_addr=_INNER_BODY, block_addr=_INNER_BODY),
            ],
            codegen=codegen,
        ),
        codegen=codegen,
    )
    outer.body = CStatements([*outer.body.statements, inner], codegen=codegen)
    root = CStatements([outer], codegen=codegen)
    successors = {
        _PRETEST_BLOCK: (_PRETEST_EXIT, _PRETEST_BODY),
        _PRETEST_BODY: (_INNER_BLOCK,),
        _INNER_BLOCK: (_INNER_EXIT, _INNER_BODY),
        _INNER_BODY: (0x20093,),
        0x20093: (_INNER_BLOCK,),
        # the inner exit falls into the enclosing latch, whose test re-enters the inner loop
        _INNER_EXIT: (_PRETEST_LATCH,),
        _PRETEST_LATCH: (_PRETEST_BLOCK,),
        _PRETEST_EXIT: (),
    }

    stats = materialize_typed_loop_continuation_conditions_8616(
        root, codegen, (outer_typed, inner_typed), successors, _lower_by_operator(codegen),
    )

    assert stats.raw_fact_count == 2
    assert stats.classified_fact_count == 1
    assert stats.materialized_count == 1
    assert stats.failure_count == 1
    assert outer.condition.tags["inertia_typed_loop_condition_key_8616"] == (0x10126, _PRETEST_BLOCK)
    assert not any(isinstance(statement, CIfBreak) for statement in outer.body.statements)
    assert inner.condition is shared
    assert shared.tags.get("inertia_typed_loop_condition_bound_8616") is None
    assert shared.tags.get("ins_addr") is None
    assert any(statement is inner_guard for statement in inner.body.statements)


_REBUILT_HEAD = 0x10120  # the matched ``cmp i, count`` block
_REBUILT_JCC = 0x10126  # its ``jl`` guard
_REBUILT_BODY = 0x1012B  # JCC taken: the loop body
_REBUILT_EXIT = 0x10128  # JCC fallthrough: leaves the loop
_REBUILT_LATCH = 0x10093  # body tail returning to the condition block


def _rebuilt_loop_fixture(*, second_loop: bool = False) -> tuple[_Codegen, CWhileLoop, CStatements, ConditionIR]:
    """Build the loop a materializer rebuilds from binary evidence, carrying no tag at all.

    ``while (i < count) {}`` re-creates the matched ``cmp``/``jl`` branch. The operands of the
    typed condition are not read by the binding, which publishes the branch identity.
    """
    codegen = _Codegen()
    value_type = SimTypeShort(False).with_arch(codegen.project.arch)

    def guard() -> CBinaryOp:
        return CBinaryOp(
            "CmpLT",
            CVariable(SimStackVariable(-4, 2, base="bp"), value_type, codegen=codegen),
            CVariable(SimStackVariable(6, 2, base="bp"), value_type, codegen=codegen),
            codegen=codegen,
        )

    loop = CWhileLoop(guard(), CStatements([], codegen=codegen), codegen=codegen)
    statements: list[object] = [loop]
    if second_loop:
        statements.append(CWhileLoop(guard(), CStatements([], codegen=codegen), codegen=codegen))
    root = CStatements(statements, codegen=codegen)
    typed = ConditionIR(
        op="slt",
        lhs=1,
        rhs=4,
        src_insn=_REBUILT_JCC,
        block_addr=_REBUILT_HEAD,
        taken_target=_REBUILT_BODY,
        fallthrough_target=_REBUILT_EXIT,
    )
    return codegen, loop, root, typed


def _rebuilt_loop_successors() -> dict[int, tuple[int, ...]]:
    """The taken edge enters the body, which returns to the condition block."""
    return {
        _REBUILT_HEAD: (_REBUILT_BODY, _REBUILT_EXIT),
        _REBUILT_BODY: (_REBUILT_LATCH,),
        _REBUILT_LATCH: (_REBUILT_HEAD,),
        _REBUILT_EXIT: (),
    }


def test_rebuilt_loop_guard_is_bound_to_its_typed_condition() -> None:
    """A Structuring step that rebuilds a loop publishes the branch identity of its guard.

    The rebuilt guard is a new node without tags: the typed loop-condition pass does not even
    collect the loop and the condition-evidence closure of the tree is incomplete. After the
    publication the guard names the matched branch, the closure holds it and the pass accounts
    for the loop.
    """
    codegen, loop, root, typed = _rebuilt_loop_fixture()
    successors = _rebuilt_loop_successors()
    untagged = materialize_typed_loop_continuation_conditions_8616(
        root, codegen, (typed,), successors, lambda _condition: loop.condition
    )
    assert untagged.raw_fact_count == 0
    assert not classify_condition_evidence_closure_8616(root, (typed,), {}).complete

    assert bind_rebuilt_loop_guard_8616(root, (typed,), _REBUILT_JCC, LoopContinuationEdge8616.TAKEN) is True

    tags = loop.condition.tags
    assert tags["inertia_typed_loop_condition_key_8616"] == (_REBUILT_JCC, _REBUILT_HEAD)
    assert (tags["ins_addr"], tags["vex_block_addr"]) == (_REBUILT_JCC, _REBUILT_HEAD)
    assert tags["inertia_typed_loop_condition_bound_8616"] is True
    assert tags["inertia_typed_loop_continuation_edge_8616"] == "taken"
    assert classify_condition_evidence_closure_8616(root, (typed,), {}).complete
    stats = materialize_typed_loop_continuation_conditions_8616(
        root, codegen, (typed,), successors, lambda _condition: loop.condition
    )
    assert (stats.raw_fact_count, stats.materialized_count, stats.failure_count) == (1, 1, 0)
    assert emitted_loop_is_held_8616(root) is True


@pytest.mark.parametrize("fault", ["unclaimed", "ambiguous", "two_loops", "constant"])
def test_rebuilt_loop_guard_is_bound_only_for_one_looped_tree_with_one_typed_condition(fault: str) -> None:
    """Controls: nothing is claimed without one typed condition or for one non-constant guard."""
    codegen, loop, root, typed = _rebuilt_loop_fixture(second_loop=fault == "two_loops")
    typed_conditions: tuple[object, ...] = (typed,)
    if fault == "unclaimed":
        typed_conditions = ()
    elif fault == "ambiguous":
        typed_conditions = (typed, replace(typed, taken_target=_REBUILT_EXIT, fallthrough_target=_REBUILT_BODY))
    elif fault == "constant":
        loop.condition = CConstant(1, SimTypeShort(False).with_arch(codegen.project.arch), codegen=codegen)
    before = dict(getattr(loop.condition, "tags", None) or {})

    assert bind_rebuilt_loop_guard_8616(root, typed_conditions, _REBUILT_JCC, LoopContinuationEdge8616.TAKEN) is False

    assert dict(getattr(loop.condition, "tags", None) or {}) == before
    assert emitted_loop_is_held_8616(root) is False
    assert not classify_condition_evidence_closure_8616(root, (typed,), {}).materialized_keys
