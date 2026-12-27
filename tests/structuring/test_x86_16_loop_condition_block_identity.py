"""Check exact block-origin condition binding at posttest loop headers."""

from dataclasses import replace
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CITE,
    CAssignment,
    CBinaryOp,
    CBreak,
    CConstant,
    CContinue,
    CDoWhileLoop,
    CIfElse,
    CStatements,
    CVariable,
)
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimRegisterVariable

import inertia.postprocess.decompiler_postprocess_typed_conditions as typed_replay
from inertia.ir.condition_ir import ConditionIR
from inertia.ir.core import IRValue, MemSpace
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.structuring.loop_condition_materialization import (
    materialize_typed_loop_continuation_conditions_8616,
)
from tests.structuring.test_x86_16_condition_lowering import _install_reach_inventory
from tests.structuring.test_x86_16_loop_condition_materialization import _Codegen, _loop_fixture


@pytest.mark.parametrize("evidence", ["proven", "foreign_operand", "unmarked", "interior", "ambiguous", "wrong_cfg"])
def test_posttest_block_origin_requires_unique_cfg_branch(evidence, monkeypatch):
    codegen, old_loop, _root, typed = _loop_fixture()
    condition = old_loop.condition
    condition.tags = {
        "ins_addr": typed.block_addr,
        "vex_block_addr": typed.block_addr,
        "inertia_jcc_materialized_8616": evidence != "unmarked",
    }
    if evidence == "interior":
        condition.tags["ins_addr"] += 1
    body = CStatements([], codegen=codegen, tags={"vex_block_addr": 0x10093})
    if evidence == "foreign_operand":
        _other_codegen, other_loop, _other_root, _other_fact = _loop_fixture()
        foreign_condition = other_loop.condition
        foreign_condition.tags = {"ins_addr": typed.taken_target, "vex_block_addr": typed.taken_target}
        body.statements = [CIfElse([(foreign_condition, CBreak(codegen=codegen))], codegen=codegen)]
    loop = CDoWhileLoop(condition, body, codegen=codegen)
    root = CStatements([loop], codegen=codegen)
    successors = {
        typed.block_addr: (typed.taken_target, typed.fallthrough_target),
        typed.fallthrough_target: (0x10093,),
        0x10093: (typed.block_addr,),
        typed.taken_target: (0x10200,),
        0x10200: (0x10093, 0x10300),
        0x10300: (),
    }
    if evidence == "wrong_cfg":
        successors[typed.block_addr] = (0x10300,)
    facts = (typed, typed) if evidence == "ambiguous" else (typed,)
    stats = materialize_typed_loop_continuation_conditions_8616(
        root, codegen, facts, successors, lambda _fact: condition,
    )
    if evidence in {"proven", "foreign_operand"}:
        assert stats.materialized_count == 1
        assert loop.condition.op == "CmpLT"
        assert loop.condition.tags["inertia_typed_loop_condition_key_8616"] == (typed.src_insn, typed.block_addr)
        codegen.cfunc = SimpleNamespace(statements=root)
        codegen._inertia_typed_conditions = [typed]
        monkeypatch.setattr(typed_replay, "_build_c_condition_expr", lambda *_args: condition)
        typed_replay._apply_typed_conditions_to_codegen_8616(codegen.project, codegen)
        assert loop.condition.op == "CmpLT"
    else:
        assert stats.materialized_count == 0
        assert loop.condition is condition


@pytest.mark.parametrize("fault", [None, "operand_only", "wrong_site", "ambiguous", "different_edges"])
def test_nested_posttest_body_owns_exact_if_statement_branch(fault):
    """Both outer paths reenter, but only one goes to the inner body's branch."""
    codegen, old_loop, _root, latch = _loop_fixture()
    branch = replace(
        latch, block_addr=0x10090, src_insn=0x10092, taken_target=0x100A0, fallthrough_target=0x10094,
    )
    decision = CBinaryOp(
        "CmpNE", old_loop.condition.lhs, old_loop.condition.rhs, codegen=codegen,
        tags={"ins_addr": branch.src_insn, "vex_block_addr": branch.block_addr},
    )
    tags = {} if fault == "operand_only" else {"ins_addr": branch.src_insn + int(fault == "wrong_site")}
    guard = CIfElse([(decision, CBreak(codegen=codegen))], codegen=codegen, tags=tags)
    loop = CDoWhileLoop(old_loop.condition, CStatements([guard], codegen=codegen), codegen=codegen)
    root = CStatements([loop], codegen=codegen)
    successors = {
        latch.block_addr: (latch.taken_target, latch.fallthrough_target),
        branch.block_addr: (branch.taken_target, 0x10140 if fault == "different_edges" else branch.fallthrough_target),
        0x10128: (branch.block_addr,), 0x100A0: (latch.block_addr,), 0x10094: (0x1012B,),
        0x1012B: (0x10128, 0x10140), 0x10140: (),
    }
    conditions = [latch, branch]
    if fault == "ambiguous":
        conditions.append(replace(branch, block_addr=0x10140))

    def lower(condition):
        assert condition == latch
        return CBinaryOp("CmpGE", old_loop.condition.lhs, old_loop.condition.rhs, codegen=codegen)

    stats = materialize_typed_loop_continuation_conditions_8616(root, codegen, conditions, successors, lower)
    if fault is not None:
        assert stats.classified_fact_count == stats.materialized_count == 0
        assert loop.condition is old_loop.condition
        return
    assert stats.classified_fact_count == stats.materialized_count == stats.changed_count == 1
    assert stats.failure_count == 0
    assert loop.condition.op == "CmpLT"


def _equality_predicate(codegen, dx, bx, cx, word, header, fault):
    """Vary the predicate independently from the native edge and its C arm."""
    decision = CBinaryOp("CmpEQ", dx, bx, codegen=codegen, tags={"ins_addr": header + 2, "vex_block_addr": header})
    if fault == "foreign_predicate":
        decision.tags["ins_addr"] = header + 1
    if fault in ("wrong_polarity", "swap", "inverted_ite", "wrong_ite"):
        decision.op = "CmpNE"
    if fault in ("inverted_ite", "wrong_ite"):
        decision = CITE(
            decision, CConstant(0, word, codegen=codegen),
            CConstant(0 if fault == "wrong_ite" else 1, word, codegen=codegen),
            codegen=codegen, tags=decision.tags,
        )
    if fault == "foreign_operand":
        decision.rhs = cx
    return decision


@pytest.mark.parametrize("fault", [
    None, "wrapped", "wrong_jump", "indirect_jump", "extra_instruction", "moved_assignment",
    "other_continue", "different_cfg", "missing_predecessor", "foreign_guard", "bypass",
    "real_groups", "multi_update", "foreign_predicate", "wrong_polarity", "foreign_operand",
    "missing_source", "swap", "inverted_ite", "wrong_ite",
])
def test_posttest_continue_to_shared_update_executes_that_update(monkeypatch, fault):
    """The native equal arm can jump to the increment or to the compare just beyond it."""
    codegen = _Codegen()
    word = SimTypeShort(True).with_arch(codegen.project.arch)

    def reg(name):
        offset, size = codegen.project.arch.registers[name]
        return CVariable(SimRegisterVariable(offset, size, ident=name), variable_type=word, codegen=codegen)

    def assign(lhs, rhs, site):
        return CAssignment(lhs, rhs, codegen=codegen, tags={"ins_addr": site, "vex_block_addr": site})

    dx, bx, cx, si = (reg(name) for name in ("dx", "bx", "cx", "si"))
    header, jump, other, update, exit_block = 0x2000, 0x2004, 0x2006, 0x2008, 0x200D
    continue_site = jump + int(fault == "other_continue")
    skipped = CContinue(codegen=codegen, tags={"ins_addr": continue_site})
    equal = CStatements([skipped], codegen=codegen) if fault == "wrapped" else skipped
    add = assign(cx, CBinaryOp("Add", cx, dx, codegen=codegen), other)
    decision = _equality_predicate(codegen, dx, bx, cx, word, header, fault)
    non_equal = CStatements([add], codegen=codegen)
    if fault == "swap":
        equal, non_equal = non_equal, equal
    arm = CIfElse(
        [(decision, equal)], else_node=non_equal, codegen=codegen,
        tags={"ins_addr": header + 2 + int(fault == "foreign_guard")},
    )
    increment = assign(
        dx, CBinaryOp("Add", dx, CConstant(1, word, codegen=codegen), codegen=codegen),
        update + int(fault == "moved_assignment"),
    )
    sequence = [arm, increment]
    if fault == "real_groups":
        sequence = [CStatements([], codegen=codegen), arm, CStatements([increment], codegen=codegen)]
    elif fault == "multi_update":
        sequence = [arm, CStatements([add, increment], codegen=codegen)]
    body = CStatements(sequence, codegen=codegen)
    guard = CBinaryOp("CmpLT", dx, si, codegen=codegen, tags={"ins_addr": update + 3, "vex_block_addr": update})
    loop = CDoWhileLoop(guard, body, codegen=codegen, tags={"ins_addr": header})
    root = CStatements([loop], codegen=codegen)
    codegen.cfunc = SimpleNamespace(addr=header, statements=root)
    destination = update + int(fault in ("different_cfg", "bypass"))
    successors = {header: (jump, other), jump: (destination,), other: (update,), update: (header, exit_block), exit_block: ()}
    edges = {
        "wrong_jump": b"\xeb\x03", "bypass": b"\xeb\x03", "indirect_jump": b"\xff\xe0",
        "extra_instruction": b"\x90\xeb\x01",
    }
    _install_reach_inventory(monkeypatch, codegen.project, codegen, (
        (header, (update,), b"\x3b\xd3\x75\x02"),
        (jump, () if fault == "missing_source" else (header,), edges.get(fault, b"\xeb\x02")),
        (other, (header,), b"\x03\xca"),
        (update, (other,) if fault == "missing_predecessor" else (jump, other), b"\x42\x3b\xd6\x7c\xf3"),
        (exit_block, (update,), b"\xc3"),
    ))
    counter = IRValue(MemSpace.REG, name="dx", offset=dx.variable.reg, size=2)
    branch = ConditionIR(
        "ne", counter, IRValue(MemSpace.REG, name="bx", offset=bx.variable.reg, size=2), width_bits=16, src_insn=header + 2,
        block_addr=header, producer_insn=header, taken_target=other, fallthrough_target=jump,
    )
    latch = ConditionIR(
        "slt", counter, IRValue(MemSpace.REG, name="si", size=2), width_bits=16, src_insn=update + 3,
        block_addr=update, producer_insn=update + 1, taken_target=header, fallthrough_target=exit_block,
    )

    def materialize():
        return materialize_typed_loop_continuation_conditions_8616(
            root, codegen, (branch, latch), successors, lambda _condition: guard,
        )

    stats = materialize()
    retained = tuple(node for node in _iter_c_nodes_deep_8616(root) if isinstance(node, CContinue))
    if fault not in (None, "wrapped", "real_groups", "swap", "inverted_ite"):
        assert retained == (skipped,)
        return
    assert not retained, "C continue bypasses the increment shared by both native paths"
    assert list(body.statements) == sequence
    assert list(_iter_c_nodes_deep_8616(body)).count(increment) == 1
    assert add in tuple(_iter_c_nodes_deep_8616(arm))
    assert stats.latch_continues.materialized_count == stats.latch_continues.classified_fact_count == 1
    assert stats.latch_continues.failure_count == 0
    assert materialize().latch_continues.raw_fact_count == 0
