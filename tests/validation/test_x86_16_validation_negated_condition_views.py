"""A logical negation chooses the branch; it does not hide what the comparison compares.

Final branch validation matches each Structuring-owned predicate against its typed
fact through cast-aware views. A structured guard clause carries the comparison under a
logical ``not``, and a zero test is an equality against zero. Both keep the typed view
that a direct comparison of the same operands receives.
"""

from __future__ import annotations

from angr.analyses.decompiler.structured_codegen.c import CBinaryOp, CIfElse, CStatements, CUnaryOp

from inertia.ir.condition_ir import ConditionIR
from inertia.ir.core import IRValue, MemSpace
from inertia.validation import validation_condition_identity as identity
from inertia.validation.tail_validation_fingerprint import _expr_fingerprint
from inertia.validation.validation_branch_conditions import (
    BranchConditionIssueKind8616,
    validate_materialized_branch_conditions_8616,
)
from inertia.validation.validation_condition_identity import condition_ir_semantic_fingerprint_8616
from tests.validation.test_x86_16_validation_additive_semantic_casts import (
    _Codegen,
    _constant,
    _semantic_view,
    _stack,
)
from tests.validation.test_x86_16_validation_loop_condition_ir import _Codegen as _TypedCodegen
from tests.validation.test_x86_16_validation_loop_condition_ir import _Project

_JCC = 0x202C
_SLOT = IRValue(MemSpace.SS, name="bp", offset=4, size=2)


def _ordered_fact() -> ConditionIR:
    """Build the signed comparison a guard clause negates."""
    return ConditionIR(
        "sge", _SLOT, IRValue(MemSpace.CONST, const=1, size=2), src_insn=_JCC, block_addr=0x2010,
    )


def _guarded_root(codegen: _Codegen, condition: CBinaryOp, *, negated: bool) -> CStatements:
    """Wrap one owned comparison, directly or under a logical not, in a minimal final AST."""
    tags = {"ins_addr": _JCC, "inertia_structuring_condition_cfg_materialized_8616": True}
    if negated:
        guarded = CUnaryOp("Not", condition, codegen=codegen)
        guarded.tags = dict(tags)
        condition = guarded
    else:
        condition.tags = dict(tags)
    body = CStatements([], codegen=codegen)
    return CStatements(
        [CIfElse([(condition, body)], else_node=None, cstyle_ifs=True, codegen=codegen)],
        codegen=codegen,
    )


def _validate(codegen: _Codegen, root: CStatements, expected: str) -> object:
    """Validate one final predicate against one typed fact."""
    return validate_materialized_branch_conditions_8616(
        codegen,
        root,
        condition_fingerprint=lambda expression: _expr_fingerprint(expression, codegen.project),
        condition_ir_fingerprint=lambda _condition: expected,
    )


def test_guard_negation_keeps_the_cast_aware_view_of_its_comparison() -> None:
    """``!(a >= 1)`` proves the same signed comparison as ``a >= 1``."""
    codegen = _Codegen()
    codegen._inertia_typed_conditions = (_ordered_fact(),)
    argument = _stack(codegen, 4, "arg_4", signed=False)
    comparison = CBinaryOp(
        "CmpGE", _semantic_view(codegen, argument, signed=True), _constant(codegen, 1), codegen=codegen,
    )
    expected = "CmpGE(stack_slot:SS:BP+0x4:size2,const:1)"

    direct = _validate(codegen, _guarded_root(codegen, comparison, negated=False), expected)
    guarded = _validate(codegen, _guarded_root(codegen, comparison, negated=True), expected)

    assert direct.passed
    assert guarded.passed


def test_guard_negation_still_refuses_another_comparison() -> None:
    """A negated predicate that is not the fact's comparison stays a mismatch."""
    codegen = _Codegen()
    codegen._inertia_typed_conditions = (_ordered_fact(),)
    argument = _stack(codegen, 4, "arg_4", signed=False)
    other = CBinaryOp(
        "CmpGT", _semantic_view(codegen, argument, signed=True), _constant(codegen, 1), codegen=codegen,
    )
    comparison = CBinaryOp(
        "CmpGE", _semantic_view(codegen, argument, signed=True), _constant(codegen, 2), codegen=codegen,
    )
    expected = "CmpGE(stack_slot:SS:BP+0x4:size2,const:1)"

    wrong_operator = _validate(codegen, _guarded_root(codegen, other, negated=True), expected)
    wrong_constant = _validate(codegen, _guarded_root(codegen, comparison, negated=True), expected)

    for report in (wrong_operator, wrong_constant):
        assert not report.passed
        assert report.issues[0].kind is BranchConditionIssueKind8616.PREDICATE_MISMATCH


def test_zero_test_fact_drops_a_same_width_sign_view_like_equality(monkeypatch) -> None:
    """``value != 0`` does not depend on the signedness the value is viewed with."""
    project = _Project()
    codegen = _TypedCodegen(project)
    argument = _stack(codegen, 4, "arg_4", signed=True)
    viewed = CBinaryOp(
        "CmpNE", _semantic_view(codegen, argument, signed=False), _constant(codegen, 0), codegen=codegen,
    )
    # The fact's operand is lowered as an unsigned view of a signed argument.
    monkeypatch.setattr(
        identity, "materialize_condition_ir_expression_8616",
        lambda _project, _codegen, _condition: viewed,
    )
    zero_test = ConditionIR("nonzero", _SLOT, None, src_insn=0x2024, block_addr=0x2010)
    equality = ConditionIR(
        "ne", _SLOT, IRValue(MemSpace.CONST, const=0, size=2), src_insn=0x2024, block_addr=0x2010,
    )
    ordered = ConditionIR(
        "uge", _SLOT, IRValue(MemSpace.CONST, const=0, size=2), src_insn=0x2024, block_addr=0x2010,
    )

    typed = condition_ir_semantic_fingerprint_8616(project, codegen, zero_test)

    assert typed is not None
    assert "SemanticCast" not in typed
    assert typed == condition_ir_semantic_fingerprint_8616(project, codegen, equality)
    # An ordering comparison keeps its unsigned view.
    assert "SemanticCast" in condition_ir_semantic_fingerprint_8616(project, codegen, ordered)
