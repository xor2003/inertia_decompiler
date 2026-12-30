"""Truncating integer casts compare by their destination in the branch-condition guard."""

from __future__ import annotations

from angr.analyses.decompiler.structured_codegen.c import CBinaryOp, CExpression
from angr.sim_type import SimType, SimTypeLong, SimTypeLongLong, SimTypeShort

from inertia.ir.condition_ir import ConditionIR
from inertia.ir.core import IRValue, MemSpace
from inertia.lowering.semantic_cast import CSemanticCast8616
from inertia.validation.validation_branch_conditions import BranchConditionValidationReport8616
from inertia.validation.validation_condition_identity import project_truncating_cast_source_sign_8616
from tests.validation.test_x86_16_validation_additive_semantic_casts import _Codegen, _stack
from tests.validation.test_x86_16_validation_negated_condition_views import _JCC as _GUARD_JCC
from tests.validation.test_x86_16_validation_negated_condition_views import _guarded_root, _validate

_HIGH_A = IRValue(MemSpace.SS, name="bp", offset=6, size=2)
_HIGH_B = IRValue(MemSpace.SS, name="bp", offset=0xA, size=2)
_SIGNED_OWNER = (
    "SemanticCast(SimTypeLong:bits=32:signed=true->SimTypeShort:bits=16:signed=true,stack_slot:SS:BP+0x6:size2)"
)
_UNSIGNED_OWNER = (
    "SemanticCast(SimTypeLong:bits=32:signed=false->SimTypeShort:bits=16:signed=true,stack_slot:SS:BP+0xa:size2)"
)


def _signed_high_word_fact() -> ConditionIR:
    """Build the signed comparison of two high words of 32-bit stack arguments."""
    return ConditionIR("sgt", _HIGH_A, _HIGH_B, src_insn=_GUARD_JCC, block_addr=0x2239)


def _truncating_view(codegen: _Codegen, word: CExpression, source: SimType, *, signed: bool) -> CSemanticCast8616:
    """Build the truncating view of one word under the signedness of its 32-bit owner."""
    return CSemanticCast8616(source, SimTypeShort(signed), word, codegen=codegen)


def _guard_report(source: SimType, *, signed: bool = True) -> BranchConditionValidationReport8616:
    """Validate the negated polarity of the high-word comparison as the live AST carries it."""
    codegen = _Codegen()
    codegen._inertia_typed_conditions = (_signed_high_word_fact(),)
    high_a = _truncating_view(codegen, _stack(codegen, 6, "arg_6"), source, signed=signed)
    high_b = _truncating_view(codegen, _stack(codegen, 0xA, "arg_a"), SimTypeLong(False), signed=signed)
    comparison = CBinaryOp("CmpLE", high_a, high_b, codegen=codegen)
    expected = f"CmpGT({_SIGNED_OWNER},{_UNSIGNED_OWNER})"
    report = _validate(codegen, _guarded_root(codegen, comparison, negated=False), expected)
    assert isinstance(report, BranchConditionValidationReport8616)
    return report


def test_truncating_cast_source_sign_is_projected_for_every_comparison() -> None:
    """A narrowing cast keeps the low bits; the wider source's signedness selects no machine bit."""
    signed = f"CmpGT({_SIGNED_OWNER},const:0x1)"
    unsigned = f"CmpGT({_SIGNED_OWNER.replace('bits=32:signed=true', 'bits=32:signed=false')},const:0x1)"

    projected_signed = project_truncating_cast_source_sign_8616(signed)
    projected_unsigned = project_truncating_cast_source_sign_8616(unsigned)

    assert projected_signed == projected_unsigned
    assert ":bits=32:signed=*" in projected_signed
    assert "->SimTypeShort:bits=16:signed=true," in projected_signed


def test_widening_and_same_width_casts_keep_their_source_signedness() -> None:
    """A cast that widens or keeps the width does depend on its source signedness."""
    widening = "CmpGT(SemanticCast(SimTypeShort:bits=16:signed=false->SimTypeLong:bits=32:signed=true,stack_slot:SS:BP+0x6:size2),const:0x1)"
    same_width = "CmpGT(SemanticCast(SimTypeLong:bits=32:signed=false->SimTypeLong:bits=32:signed=true,stack_slot:SS:BP+0x6:size2),const:0x1)"

    assert project_truncating_cast_source_sign_8616(widening) == widening
    assert project_truncating_cast_source_sign_8616(same_width) == same_width


def test_truncating_view_built_before_declaration_refinement_passes_the_guard() -> None:
    """The live view was typed ``unsigned long`` before its owner became ``long``."""
    report = _guard_report(SimTypeLong(False))

    assert report.passed, [issue.token for issue in report.issues]


def test_truncating_view_with_another_destination_signedness_still_fails() -> None:
    """An unsigned word view is another comparison."""
    report = _guard_report(SimTypeLong(False), signed=False)

    assert not report.passed


def test_truncating_view_with_another_source_width_still_fails() -> None:
    """A wider source is another storage."""
    report = _guard_report(SimTypeLongLong(False))

    assert not report.passed
