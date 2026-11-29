"""Layer: Types/Lowering tests.
Responsibility: a self-XOR over an effect-free operand becomes a typed zero and frees the call capture
it alone kept alive, with a closed ledger; any other Xor, a self-XOR whose operand could call or assign,
and a capture anything else still reads stay unchanged.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CConstant,
    CExpressionStatement,
    CFunctionCall,
    CStatements,
    CVariable,
)
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimRegisterVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.self_xor_zero_identities import (
    SelfXorZeroIdentityVerdict8616,
    lower_self_xor_zero_identities_8616,
)


class _DummyCodegen:
    def __init__(self) -> None:
        self.project = SimpleNamespace(arch=Arch86_16())
        self.cstyle_null_cmp = False

    def next_idx(self, _name: str) -> int:
        return 0

    def next_node_idx(self) -> int:
        return 0

    def next_ident(self, name: str) -> str:
        return name


def _carrier(codegen: _DummyCodegen, name: str, reg: int = 0, *, ident: str = "ir_2") -> CVariable:
    """Build one register SSA variable: the region and ident make its identity exact."""
    return CVariable(
        SimRegisterVariable(reg, 2, name=name, ident=ident, region=0x4010),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )


def _install(codegen: _DummyCodegen, statement: object) -> CStatements:
    root = CStatements([statement], codegen=codegen)
    codegen.cfunc = SimpleNamespace(statements=root)
    return root


def _call(codegen: _DummyCodegen) -> CFunctionCall:
    return CFunctionCall(
        "callee", SimpleNamespace(addr=0x12000, prototype=None, prototype_libname=None), [],
        tags={"ins_addr": 0x10100}, codegen=codegen,
    )


def test_self_xor_of_one_carrier_becomes_a_typed_zero() -> None:
    """``x ^ x`` is zero for every integer, so its operands supply no value."""
    codegen = _DummyCodegen()
    result = _carrier(codegen, "dx")
    operand = _carrier(codegen, "ax", ident="ir_2")
    xor = CBinaryOp("Xor", operand, operand, codegen=codegen)
    xor_type = xor.type
    root = _install(codegen, CAssignment(result, xor, codegen=codegen))

    lowered = lower_self_xor_zero_identities_8616(codegen)

    assert lowered.changed is True
    assert lowered.verdict is SelfXorZeroIdentityVerdict8616.MATERIALIZED
    assert lowered.stats.raw_fact_count == 1
    assert lowered.stats.normalized_fact_count == 1
    assert lowered.stats.classified_fact_count == 1
    assert lowered.stats.materialized_count == 1
    assert lowered.stats.failure_count == 0
    [statement] = root.statements
    assert isinstance(statement, CAssignment) and statement.lhs is result
    assert isinstance(statement.rhs, CConstant) and statement.rhs.value == 0
    assert statement.rhs.type is xor_type


def test_self_xor_folds_inside_a_larger_expression() -> None:
    """Only the self-XOR node is replaced; its neighbors keep their operands."""
    codegen = _DummyCodegen()
    result = _carrier(codegen, "dx")
    operand = _carrier(codegen, "ax", ident="ir_2")
    other = _carrier(codegen, "bx")
    xor = CBinaryOp("Xor", operand, operand, codegen=codegen)
    total = CBinaryOp("Add", xor, other, codegen=codegen)
    _install(codegen, CAssignment(result, total, codegen=codegen))

    lowered = lower_self_xor_zero_identities_8616(codegen)

    assert lowered.stats.raw_fact_count == 1 and lowered.stats.materialized_count == 1
    assert isinstance(total.lhs, CConstant) and total.lhs.value == 0
    assert total.rhs is other


@pytest.mark.parametrize(
    "shape",
    [
        "different_operands",   # x ^ y reads both values
        "effectful_operand",    # a call on either side must still run
        "nested_call_operand",  # a call nested in the operand is an effect too
    ],
)
def test_other_xors_stay_unchanged(shape: str) -> None:
    """Only an identical, effect-free pair of operands proves the identity."""
    codegen = _DummyCodegen()
    result = _carrier(codegen, "dx")
    if shape == "different_operands":
        lhs, rhs = _carrier(codegen, "ax", ident="ir_2"), _carrier(codegen, "bx", reg=12)
    elif shape == "effectful_operand":
        lhs, rhs = _call(codegen), _call(codegen)
    else:
        operand = CBinaryOp("Add", _call(codegen), CConstant(1, SimTypeShort(False), codegen=codegen), codegen=codegen)
        lhs = rhs = operand
    xor = CBinaryOp("Xor", lhs, rhs, codegen=codegen)
    _install(codegen, CAssignment(result, xor, codegen=codegen))

    lowered = lower_self_xor_zero_identities_8616(codegen)

    assert lowered.changed is False
    assert lowered.verdict is SelfXorZeroIdentityVerdict8616.NO_CANDIDATE
    assert xor.lhs is lhs and xor.rhs is rhs
    assert lowered.stats.raw_fact_count == 1 and lowered.stats.classified_fact_count == 0
    assert lowered.stats.normalized_fact_count == (0 if shape == "different_operands" else 1)


def test_a_tree_without_a_self_xor_reports_no_candidate() -> None:
    codegen = _DummyCodegen()
    call = _call(codegen)
    _install(codegen, CExpressionStatement(call, codegen=codegen))

    lowered = lower_self_xor_zero_identities_8616(codegen)

    assert lowered.verdict is SelfXorZeroIdentityVerdict8616.NO_CANDIDATE
    assert lowered.stats.raw_fact_count == 0 and lowered.changed is False


def test_a_missing_tree_reports_no_candidate() -> None:
    lowered = lower_self_xor_zero_identities_8616(SimpleNamespace())

    assert lowered.verdict is SelfXorZeroIdentityVerdict8616.NO_CANDIDATE
    assert lowered.stats.materialized_count == 0


def _captured_call(codegen: _DummyCodegen, capture: CVariable) -> tuple[CStatements, CFunctionCall, CAssignment]:
    """Install ``capture = f(); result = capture ^ capture`` and return the tree, call and capture."""
    call = CFunctionCall(
        "callee", SimpleNamespace(addr=0x12000, prototype=None, prototype_libname=None), [],
        tags={"ins_addr": 0x10100}, codegen=codegen,
    )
    assignment = CAssignment(capture, call, codegen=codegen)
    result = _carrier(codegen, "dx", reg=4, ident="ir_3")
    xor = CBinaryOp("Xor", capture, capture, codegen=codegen)
    zero = CAssignment(result, xor, codegen=codegen)
    root = CStatements([assignment, zero], codegen=codegen)
    codegen.cfunc = SimpleNamespace(statements=root)
    return root, call, assignment


def test_the_call_capture_a_self_xor_alone_kept_alive_becomes_the_standalone_call() -> None:
    """``v = f(); r = v ^ v`` keeps only the call: ``f(); r = 0``."""
    codegen = _DummyCodegen()
    capture = _carrier(codegen, "ax")
    root, call, _assignment = _captured_call(codegen, capture)

    lowered = lower_self_xor_zero_identities_8616(codegen)

    assert lowered.changed is True
    assert lowered.verdict is SelfXorZeroIdentityVerdict8616.MATERIALIZED
    assert lowered.stats.materialized_count == 1 and lowered.stats.failure_count == 0
    assert lowered.stats.capture_raw_fact_count == 1
    assert lowered.stats.capture_normalized_count == 1
    assert lowered.stats.capture_materialized_count == 1
    assert lowered.stats.capture_failure_count == 0
    [first, second] = root.statements
    assert isinstance(first, CExpressionStatement) and first.expr is call
    assert isinstance(second, CAssignment) and isinstance(second.rhs, CConstant) and second.rhs.value == 0


def test_a_capture_anything_else_still_reads_is_kept() -> None:
    """A later genuine read of the register keeps its definition: only the self-XOR folds."""
    codegen = _DummyCodegen()
    capture = _carrier(codegen, "ax")
    root, _call, assignment = _captured_call(codegen, capture)
    later = _carrier(codegen, "bx", reg=12, ident="ir_4")
    read = CAssignment(later, CBinaryOp("Add", capture, CConstant(1, SimTypeShort(False), codegen=codegen), codegen=codegen), codegen=codegen)
    root.statements = [*root.statements, read]

    lowered = lower_self_xor_zero_identities_8616(codegen)

    assert lowered.stats.materialized_count == 1
    assert lowered.stats.capture_raw_fact_count == 1 and lowered.stats.capture_normalized_count == 0
    assert lowered.stats.capture_materialized_count == 0 and lowered.stats.capture_failure_count == 0
    [first, second, third] = root.statements
    assert first is assignment and second.rhs.value == 0 and third is read
