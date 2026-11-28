from __future__ import annotations

from types import SimpleNamespace

from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CConstant,
    CExpression,
    CExpressionStatement,
    CFunctionCall,
    CStatements,
    CStructuredCodeGenerator,
    CVariable,
)
from angr.sim_type import SimTypeChar, SimTypeShort
from angr.sim_variable import SimRegisterVariable
from archinfo import ArchX86

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.structured_intrinsics import (
    INSERT_BASE_BITS_TAG_8616,
    INSERT_VALUE_BITS_TAG_8616,
    apply_codegen_insert_widths_8616,
    lower_structured_insert_call_8616,
    lower_structured_insert_intrinsics_8616,
    prune_unused_structured_insert_intrinsics_8616,
    tagged_insert_widths_8616,
)


class _DummyCodegen:
    def __init__(self) -> None:
        self._idx = 0
        self.project = SimpleNamespace(arch=Arch86_16())
        self.cstyle_null_cmp = False
        root = CStatements([], codegen=self)
        self.cfunc = SimpleNamespace(statements=root)

    def next_idx(self, _name: str) -> int:
        self._idx += 1
        return self._idx
    def next_node_idx(self) -> int:
        return self.next_idx("")
    def next_ident(self, name: str) -> str:
        return name


def _constant(value: int, codegen: _DummyCodegen) -> CConstant:
    return CConstant(value, SimTypeShort(False), codegen=codegen)


def test_unused_pure_insert_intrinsic_is_removed_before_c_emission() -> None:
    codegen = _DummyCodegen()
    insert = CFunctionCall("_INSERT", None, [_constant(3, codegen)], codegen=codegen)
    codegen.cfunc.statements = CStatements(
        [CExpressionStatement(insert, codegen=codegen)],
        codegen=codegen,
    )

    changed = prune_unused_structured_insert_intrinsics_8616(codegen)

    assert changed is True
    assert codegen.cfunc.statements.statements == []
    stats = codegen._inertia_structured_intrinsic_lowering_stats_8616
    assert (
        stats.raw_fact_count,
        stats.normalized_fact_count,
        stats.classified_fact_count,
        stats.materialized_count,
        stats.failure_count,
    ) == (1, 1, 1, 1, 0)


def test_complete_insert_intrinsic_lowers_to_exact_little_endian_bit_insert() -> None:
    codegen = _DummyCodegen()
    base = _constant(0x1234, codegen)
    offset = _constant(0, codegen)
    value = CFunctionCall("SEG_U8", None, [_constant(0, codegen), _constant(1, codegen)], codegen=codegen)
    insert = CFunctionCall("_INSERT", None, [base, offset, value], codegen=codegen)
    carrier = CVariable(SimRegisterVariable(0, 2, ident=1, region=0x1000), codegen=codegen)
    assignment = CAssignment(carrier, insert, codegen=codegen)
    codegen.cfunc.statements = CStatements([assignment], codegen=codegen)

    changed = lower_structured_insert_intrinsics_8616(codegen)

    assert changed is True
    lowered = assignment.rhs
    assert isinstance(lowered, CBinaryOp)
    assert lowered.op == "Or"
    assert isinstance(lowered.lhs, CBinaryOp)
    assert lowered.lhs.op == "And"
    assert lowered.lhs.rhs.value == 0xFF00
    assert isinstance(lowered.rhs, CBinaryOp)
    assert lowered.rhs.op == "And"
    assert lowered.rhs.rhs.value == 0xFF
    stats = codegen._inertia_structured_intrinsic_lowering_stats_8616
    assert stats.classified_fact_count == 1
    assert stats.materialized_count == 1
    assert stats.failure_count == 0


def test_insert_intrinsic_uses_wider_result_type_after_base_is_narrowed() -> None:
    codegen = _DummyCodegen()
    base = CVariable(SimRegisterVariable(0, 1, ident=1, region=0x1000), codegen=codegen)
    offset = _constant(1, codegen)
    value = CConstant(0, SimTypeChar(False), codegen=codegen)
    insert = CFunctionCall("_INSERT", None, [base, offset, value], codegen=codegen)

    lowered = lower_structured_insert_call_8616(insert)

    assert isinstance(lowered, CBinaryOp)
    assert lowered.op == "Or"
    assert isinstance(lowered.lhs, CBinaryOp)
    assert lowered.lhs.rhs.value == 0xFF
    assert isinstance(lowered.rhs, CBinaryOp)
    assert lowered.rhs.op == "Shl"


def _cast_collapsed_insert(codegen: _DummyCodegen) -> CFunctionCall:
    """The shape angr leaves after its cast collapsing: constant base typed as one lane, un-narrowed value."""
    base = CConstant(0x0800, SimTypeChar(False), codegen=codegen)
    offset = CConstant(1, SimTypeShort(False), codegen=codegen)
    shifted = CBinaryOp("Shr", _constant(0x1234, codegen), _constant(8, codegen), codegen=codegen)
    value = CBinaryOp("And", shifted, _constant(1, codegen), codegen=codegen)
    return CFunctionCall("_INSERT", None, [base, offset, value], codegen=codegen)


def test_insert_whose_c_types_cannot_hold_the_field_is_refused() -> None:
    """Without the AIL widths a 16-bit value at byte 1 of a 16-bit base is contradictory."""
    lowered = lower_structured_insert_call_8616(_cast_collapsed_insert(_DummyCodegen()))

    assert lowered is None


def test_tagged_ail_widths_lower_the_cast_collapsed_insert() -> None:
    """The AIL widths decide: an 8-bit value goes into byte 1 of the 16-bit base."""
    insert = _cast_collapsed_insert(_DummyCodegen())
    insert.tags = {INSERT_BASE_BITS_TAG_8616: 16, INSERT_VALUE_BITS_TAG_8616: 8}

    assert tagged_insert_widths_8616(insert) is not None
    assert tagged_insert_widths_8616(insert).base_bits == 16
    assert tagged_insert_widths_8616(insert).value_bits == 8
    lowered = lower_structured_insert_call_8616(insert)

    assert isinstance(lowered, CBinaryOp)
    assert lowered.op == "Or"
    assert lowered.type is not None and lowered.type.size == 16
    assert isinstance(lowered.lhs, CBinaryOp)
    assert lowered.lhs.op == "And"
    assert lowered.lhs.rhs.value == 0x00FF
    assert isinstance(lowered.rhs, CBinaryOp)
    assert lowered.rhs.op == "Shl"
    assert lowered.rhs.rhs.value == 8
    assert isinstance(lowered.rhs.lhs, CBinaryOp)
    assert lowered.rhs.lhs.op == "And"
    assert lowered.rhs.lhs.rhs.value == 0xFF
    assert lowered.rhs.lhs.lhs is insert.args[2]


def test_tagged_width_disagreeing_with_the_c_result_is_refused() -> None:
    """A stale tag never overrides the width the C node itself claims."""
    insert = _cast_collapsed_insert(_DummyCodegen())
    insert.tags = {INSERT_BASE_BITS_TAG_8616: 32, INSERT_VALUE_BITS_TAG_8616: 8}

    assert lower_structured_insert_call_8616(insert) is None


def test_malformed_width_tags_are_ignored() -> None:
    """Booleans, zeros and non-integers carry no width."""
    for tags in (
        {INSERT_BASE_BITS_TAG_8616: True, INSERT_VALUE_BITS_TAG_8616: 8},
        {INSERT_BASE_BITS_TAG_8616: 16, INSERT_VALUE_BITS_TAG_8616: 0},
        {INSERT_BASE_BITS_TAG_8616: 16},
        {INSERT_BASE_BITS_TAG_8616: "16", INSERT_VALUE_BITS_TAG_8616: 8},
    ):
        insert = _cast_collapsed_insert(_DummyCodegen())
        insert.tags = tags

        assert tagged_insert_widths_8616(insert) is None
        assert lower_structured_insert_call_8616(insert) is None


class _InsertCodegen(_DummyCodegen):
    """Codegen stand-in whose operand handler unwraps AIL stand-ins carrying ``bits``."""

    def _handle(self, node: SimpleNamespace) -> CExpression:
        return node.c


def _insert_expression(base: int, value_bits: int) -> SimpleNamespace:
    """AIL Insert stand-in: a 16-bit base, byte offset 1, and a field of ``value_bits``."""
    codegen = _InsertCodegen()
    return SimpleNamespace(
        bits=16,
        base=SimpleNamespace(bits=16, c=CConstant(base, SimTypeChar(False), codegen=codegen)),
        offset=SimpleNamespace(c=CConstant(1, SimTypeShort(False), codegen=codegen)),
        value=SimpleNamespace(bits=value_bits, c=CConstant(0x5A, SimTypeShort(False), codegen=codegen)),
    )


def test_codegen_adapter_carries_ail_widths_on_the_insert_pseudo_call() -> None:
    apply_codegen_insert_widths_8616()
    apply_codegen_insert_widths_8616()
    codegen = _InsertCodegen()
    expression = _insert_expression(0x0800, 8)

    result = CStructuredCodeGenerator._handle_Expr_Insert(codegen, expression)

    assert isinstance(result, CFunctionCall)
    assert result.callee_target == "_INSERT"
    assert result.tags == {INSERT_BASE_BITS_TAG_8616: 16, INSERT_VALUE_BITS_TAG_8616: 8}
    assert lower_structured_insert_call_8616(result) is not None
    assert expression.base.c.tags == {}


def test_codegen_adapter_leaves_other_architectures_and_malformed_widths_untagged() -> None:
    apply_codegen_insert_widths_8616()
    other = _InsertCodegen()
    other.project = SimpleNamespace(arch=ArchX86())
    assert CStructuredCodeGenerator._handle_Expr_Insert(other, _insert_expression(0x0800, 8)).tags == {}
    assert CStructuredCodeGenerator._handle_Expr_Insert(_InsertCodegen(), _insert_expression(0x0800, True)).tags == {}


def test_direct_unused_insert_expression_is_removed_from_statement_list() -> None:
    codegen = _DummyCodegen()
    insert = CFunctionCall("_INSERT", None, [_constant(3, codegen)], codegen=codegen)
    codegen.cfunc.statements = CStatements([insert], codegen=codegen)

    changed = prune_unused_structured_insert_intrinsics_8616(codegen)

    assert changed is True
    assert codegen.cfunc.statements.statements == []


def test_unused_insert_assignment_to_unread_exact_carrier_is_removed() -> None:
    codegen = _DummyCodegen()
    carrier = CVariable(SimRegisterVariable(0, 2, ident=1, region=0x1000), codegen=codegen)
    insert = CFunctionCall("_INSERT", None, [_constant(3, codegen)], codegen=codegen)
    codegen.cfunc.statements = CStatements(
        [CAssignment(carrier, insert, codegen=codegen)],
        codegen=codegen,
    )

    changed = prune_unused_structured_insert_intrinsics_8616(codegen)

    assert changed is True
    assert codegen.cfunc.statements.statements == []


def test_insert_assignment_with_exact_carrier_read_is_retained() -> None:
    codegen = _DummyCodegen()
    register = SimRegisterVariable(0, 2, ident=1, region=0x1000)
    carrier_lhs = CVariable(register, codegen=codegen)
    carrier_read = CVariable(register, codegen=codegen)
    insert = CFunctionCall("_INSERT", None, [_constant(3, codegen)], codegen=codegen)
    assignment = CAssignment(carrier_lhs, insert, codegen=codegen)
    read_statement = CExpressionStatement(carrier_read, codegen=codegen)
    codegen.cfunc.statements = CStatements([assignment, read_statement], codegen=codegen)

    changed = prune_unused_structured_insert_intrinsics_8616(codegen)

    assert changed is False
    assert codegen.cfunc.statements.statements == [assignment, read_statement]


def test_insert_assignment_with_shared_carrier_node_read_is_retained() -> None:
    codegen = _DummyCodegen()
    carrier = CVariable(SimRegisterVariable(0, 2, ident=1, region=0x1000), codegen=codegen)
    insert = CFunctionCall("_INSERT", None, [_constant(3, codegen)], codegen=codegen)
    assignment = CAssignment(carrier, insert, codegen=codegen)
    read_statement = CExpressionStatement(carrier, codegen=codegen)
    codegen.cfunc.statements = CStatements([assignment, read_statement], codegen=codegen)

    changed = prune_unused_structured_insert_intrinsics_8616(codegen)

    assert changed is False
    assert codegen.cfunc.statements.statements == [assignment, read_statement]


def test_insert_intrinsic_with_effectful_argument_is_retained() -> None:
    codegen = _DummyCodegen()
    effectful_argument = CFunctionCall("sub_1234", None, [], codegen=codegen)
    insert = CFunctionCall("_INSERT", None, [effectful_argument], codegen=codegen)
    statement = CExpressionStatement(insert, codegen=codegen)
    codegen.cfunc.statements = CStatements([statement], codegen=codegen)

    changed = prune_unused_structured_insert_intrinsics_8616(codegen)

    assert changed is False
    assert codegen.cfunc.statements.statements == [statement]
    stats = codegen._inertia_structured_intrinsic_lowering_stats_8616
    assert stats.raw_fact_count == 1
    assert stats.classified_fact_count == 0
    assert stats.materialized_count == 0
