"""Tests for reading a typed predicate's frame slots through the stack copies they hold.

Layer: Tests (Validation of materialized branch conditions).
Responsibility: pin when the validator may accept a surface that reads the source
of a copied frame slot instead of the slot the typed fact names, and the typed
cause it reports for every refusal.
"""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CIfElse,
    CStatements,
    CVariable,
)
from angr.sim_type import SimTypeChar
from angr.sim_variable import SimStackVariable

import inertia.validation.validation_branch_conditions as vbc
from inertia.ir.condition_ir import ConditionIR, ConditionRegisterBindingIR
from inertia.ir.core import IRBinaryValue, IRValue, MemSpace
from inertia.lowering.real_mode_linear_contracts import (
    DirectStackSlotCopy8616,
    DirectStackWriteInventory8616,
    DirectStackWriteSite8616,
)
from tests.validation.test_x86_16_validation_branch_conditions import _Codegen


def _site(offset: int, ins: int, width: int = 1) -> DirectStackWriteSite8616:
    return DirectStackWriteSite8616(offset, width, ins)


_COPY_A = DirectStackSlotCopy8616(-1, 1, 4, None, False, 0x1009)
_COPY_B = DirectStackSlotCopy8616(-2, 1, 6, None, False, 0x100F)
_READS = (_site(4, 0x1006), _site(6, 0x100C), _site(-1, 0x1012), _site(-2, 0x1016))
_JCC = 0x101D


def _inventory() -> DirectStackWriteInventory8616:
    decoded = (
        0x1000,
        0x1001,
        0x1003,
        0x1006,
        0x1009,
        0x100C,
        0x100F,
        0x1012,
        0x1015,
        0x1016,
        0x1019,
        0x101B,
        _JCC,
        0x101F,
        0x1022,
        0x1024,
        0x1026,
        0x1028,
        0x102A,
        0x102B,
    )
    writes = (_site(-1, 0x1009), _site(-2, 0x100F))
    return DirectStackWriteInventory8616(
        decoded_instruction_addrs=frozenset(decoded),
        write_sites=writes,
        unknown_write_sites=_READS,
        raw_fact_count=20,
        normalized_fact_count=20,
        classified_fact_count=6,
        materialized_count=2,
        failure_count=4,
        instruction_classes_complete=True,
        read_sites=_READS,
        execution_barrier_addrs=frozenset({0x1000, _JCC, 0x1022, 0x1026, 0x102A, 0x102B}),
        branch_target_addrs=frozenset({0x1024, 0x1026, 0x1028}),
        unresolved_branch_addrs=frozenset(),
    )


def _slot(offset: int, read: int | None = None) -> IRValue:
    return IRValue(MemSpace.SS, name="bp", offset=offset, size=1, memory_access_insn=read)


def _zero_extended(value: object) -> IRBinaryValue:
    return IRBinaryValue("and", value, IRValue(MemSpace.CONST, const=255, size=2), size=2)


def _fact() -> ConditionIR:
    """The typed ``sc_lt_uc`` predicate: a signed frame byte against ``dx = [bp-2] & 0xff``."""
    return ConditionIR(
        "sge",
        _slot(-1, 0x1012),
        IRValue(MemSpace.REG, name="dx", size=2),
        src_insn=_JCC,
        block_addr=0x1000,
        producer_insn=0x101B,
        producer_semantics=("cmp_reg_reg16", "ax", "dx"),
        register_bindings=(ConditionRegisterBindingIR("dx", _zero_extended(_slot(-2))),),
    )


_EXPECTED = "CmpGE(And(stack_slot:SS:BP-0x1:size1,const:255),And(stack_slot:SS:BP-0x2:size1,const:255))"


def _codegen(
    *, inventory: DirectStackWriteInventory8616 | None, copies: tuple[DirectStackSlotCopy8616, ...]
) -> SimpleNamespace:
    records = []
    for copy in copies:
        records.append(
            (
                ("dst_offset", copy.dst_offset),
                ("width", copy.width),
                ("source_kind", "stack_slot"),
                ("source_offset", copy.source_offset),
                ("source_access_width", copy.source_access_width),
                ("source_sign_extend", copy.source_sign_extend),
                ("ins_addr", copy.ins_addr),
            )
        )
    codegen = SimpleNamespace(_inertia_direct_stack_move_evidence_8616=tuple(records))
    if inventory is not None:
        codegen._inertia_direct_stack_write_inventory_8616 = inventory
    return codegen


def _lhs_verdict(
    inventory: DirectStackWriteInventory8616 | None, copies: tuple[DirectStackSlotCopy8616, ...] = (_COPY_A, _COPY_B)
) -> tuple[object, object]:
    fact = _fact()
    operands = vbc._condition_stack_slot_operands_8616(fact)
    own_reads = []
    for operand in operands:
        own_reads.append((operand.offset, operand.size, operand.memory_access_insn))
    return vbc._prove_stack_slot_copy_8616(operands[0], _JCC, tuple(own_reads), copies, inventory)


def test_fact_operands_resolve_a_bound_register_to_its_frame_slot() -> None:
    operands = vbc._condition_stack_slot_operands_8616(_fact())

    assert [(operand.offset, operand.memory_access_insn) for operand in operands] == [(-1, 0x1012), (-2, None)]


def test_copied_frame_slots_project_the_typed_predicate_to_their_sources() -> None:
    codegen = _codegen(inventory=_inventory(), copies=(_COPY_A, _COPY_B))

    projected, causes = vbc._proven_stack_copy_condition_fingerprints_8616(codegen, _fact(), _EXPECTED, None)

    # The fingerprint normalizer drops the ``& 0xff`` view of a one-byte slot.
    assert causes == ()
    assert "CmpGE(stack_slot:SS:BP+0x4:size1,stack_slot:SS:BP+0x6:size1)" in projected
    assert "CmpLT(stack_slot:SS:BP+0x4:size1,stack_slot:SS:BP+0x6:size1)" in projected
    assert _lhs_verdict(_inventory()) == (vbc.StackSlotCopyProofKind8616.PROVEN, 4)


def test_a_fact_without_frame_slots_offers_no_projection() -> None:
    fact = ConditionIR(
        "eq",
        IRValue(MemSpace.REG, name="ax", size=2),
        IRValue(MemSpace.CONST, const=0, size=2),
        src_insn=_JCC,
        block_addr=0x1000,
    )

    projected, causes = vbc._proven_stack_copy_condition_fingerprints_8616(
        _codegen(inventory=_inventory(), copies=(_COPY_A, _COPY_B)), fact, "CmpEQ(reg:ax,const:0)", None
    )

    assert projected == frozenset()
    assert causes == ()


@pytest.mark.parametrize(
    "inventory",
    [
        pytest.param(
            replace(_inventory(), write_sites=(_site(-1, 0x1009), _site(-2, 0x100F), _site(4, 0x1015))),
            id="source-slot-write",
        ),
        pytest.param(
            replace(_inventory(), write_sites=(_site(-1, 0x1009), _site(-2, 0x100F), _site(-1, 0x1019))),
            id="copied-slot-write-after-read",
        ),
        pytest.param(
            replace(_inventory(), write_sites=(_site(-1, 0x1009), _site(-2, 0x100F), _site(4, 0x1015, 2))),
            id="overlapping-word-write",
        ),
    ],
)
def test_an_inventoried_write_before_the_branch_refuses_the_copy(inventory: DirectStackWriteInventory8616) -> None:
    assert _lhs_verdict(inventory) == (vbc.StackSlotCopyProofKind8616.WRITE_BEFORE_USE, None)


@pytest.mark.parametrize(
    "inventory,cause",
    [
        pytest.param(
            replace(_inventory(), execution_barrier_addrs=frozenset({0x1000, 0x1015, 0x1022})),
            vbc.StackSlotCopyProofKind8616.EXECUTION_BARRIER_BEFORE_USE,
            id="call-between",
        ),
        pytest.param(
            replace(_inventory(), branch_target_addrs=frozenset({0x1012, 0x1026})),
            vbc.StackSlotCopyProofKind8616.BRANCH_ENTRY_BEFORE_USE,
            id="branch-into-the-run",
        ),
        pytest.param(
            replace(_inventory(), branch_target_addrs=frozenset({_JCC})),
            vbc.StackSlotCopyProofKind8616.BRANCH_ENTRY_BEFORE_USE,
            id="branch-to-the-jcc",
        ),
        pytest.param(
            replace(_inventory(), unresolved_branch_addrs=frozenset({0x1030})),
            vbc.StackSlotCopyProofKind8616.UNRESOLVED_BRANCH,
            id="indirect-branch",
        ),
        pytest.param(
            replace(_inventory(), instruction_classes_complete=False),
            vbc.StackSlotCopyProofKind8616.INSTRUCTION_CLASSES_UNKNOWN,
            id="instruction-classes-unknown",
        ),
        pytest.param(
            replace(_inventory(), decoded_instruction_addrs=frozenset({0x1000, 0x1009, 0x1012})),
            vbc.StackSlotCopyProofKind8616.UNDECODED_INSTRUCTION,
            id="undecoded-branch",
        ),
        pytest.param(
            replace(_inventory(), read_sites=(), unknown_write_sites=(*_READS, _site(-1, 0x1015))),
            vbc.StackSlotCopyProofKind8616.UNPROVEN_ACCESS_BEFORE_USE,
            id="unclassified-access",
        ),
    ],
)
def test_control_flow_or_an_unclassified_access_before_the_branch_refuses_the_copy(
    inventory: DirectStackWriteInventory8616, cause: vbc.StackSlotCopyProofKind8616
) -> None:
    assert _lhs_verdict(inventory) == (cause, None)


def test_a_read_the_fact_does_not_name_is_accepted_once_capstone_proved_it() -> None:
    # The typed fact anchors its own read at 0x1012; a second proven read of the slot at 0x1015 rewrites nothing.
    inventory = replace(
        _inventory(), read_sites=(*_READS, _site(-1, 0x1015)), unknown_write_sites=(*_READS, _site(-1, 0x1015))
    )

    assert _lhs_verdict(inventory) == (vbc.StackSlotCopyProofKind8616.PROVEN, 4)


@pytest.mark.parametrize(
    "copies,cause",
    [
        pytest.param((), vbc.StackSlotCopyProofKind8616.NO_SLOT_COPY, id="no-copy"),
        pytest.param((_COPY_B,), vbc.StackSlotCopyProofKind8616.NO_SLOT_COPY, id="copy-of-another-slot"),
        pytest.param(
            (replace(_COPY_A, width=2),), vbc.StackSlotCopyProofKind8616.NO_SLOT_COPY, id="copy-of-another-width"
        ),
        pytest.param(
            (replace(_COPY_A, source_sign_extend=True),),
            vbc.StackSlotCopyProofKind8616.NARROWING_COPY,
            id="sign-extended-source",
        ),
        pytest.param(
            (replace(_COPY_A, ins_addr=0x1016),),
            vbc.StackSlotCopyProofKind8616.COPY_AFTER_USE,
            id="copy-after-the-read",
        ),
    ],
)
def test_only_a_whole_same_width_copy_before_the_read_proves_the_slot(
    copies: tuple[DirectStackSlotCopy8616, ...], cause: vbc.StackSlotCopyProofKind8616
) -> None:
    assert _lhs_verdict(_inventory(), copies) == (cause, None)


def test_a_narrowed_source_copy_does_not_prove_a_wider_slot() -> None:
    word = IRValue(MemSpace.SS, name="bp", offset=-4, size=2, memory_access_insn=0x1012)
    narrowed = (DirectStackSlotCopy8616(-4, 2, 6, 1, False, 0x1009),)

    verdict = vbc._prove_stack_slot_copy_8616(word, _JCC, ((-4, 2, 0x1012),), narrowed, _inventory())

    assert verdict == (vbc.StackSlotCopyProofKind8616.NARROWING_COPY, None)


def test_a_slot_value_without_a_read_instruction_needs_one_proven_read() -> None:
    fact = replace(_fact(), lhs=_slot(-1))
    verdict = vbc._prove_stack_slot_copy_8616(fact.lhs, _JCC, ((-1, 1, None),), (_COPY_A,), _inventory())
    assert verdict == (vbc.StackSlotCopyProofKind8616.PROVEN, 4)

    two_reads = replace(_inventory(), read_sites=(*_READS, _site(-1, 0x1015)))
    verdict = vbc._prove_stack_slot_copy_8616(fact.lhs, _JCC, ((-1, 1, None),), (_COPY_A,), two_reads)
    assert verdict == (vbc.StackSlotCopyProofKind8616.NO_READ_INSTRUCTION, None)

    no_reads = replace(_inventory(), read_sites=())
    verdict = vbc._prove_stack_slot_copy_8616(fact.lhs, _JCC, ((-1, 1, None),), (_COPY_A,), no_reads)
    assert verdict == (vbc.StackSlotCopyProofKind8616.NO_READ_INSTRUCTION, None)


def test_without_lowering_evidence_nothing_is_proven() -> None:
    fact = _fact()
    operands = vbc._condition_stack_slot_operands_8616(fact)
    own_reads = ((-1, 1, 0x1012), (-2, 1, None))

    assert vbc._prove_stack_slot_copy_8616(operands[0], _JCC, own_reads, (_COPY_A,), None) == (
        vbc.StackSlotCopyProofKind8616.NO_INSTRUCTION_INVENTORY,
        None,
    )
    projected, causes = vbc._proven_stack_copy_condition_fingerprints_8616(SimpleNamespace(), fact, _EXPECTED, None)
    assert projected == frozenset()
    assert causes == (
        vbc.StackSlotCopyProofKind8616.NO_INSTRUCTION_INVENTORY,
        vbc.StackSlotCopyProofKind8616.NO_INSTRUCTION_INVENTORY,
    )


def _surface_fingerprint(expression: object) -> str:
    if isinstance(expression, CBinaryOp):
        return f"{expression.op}({_surface_fingerprint(expression.lhs)},{_surface_fingerprint(expression.rhs)})"
    if isinstance(expression, CVariable):
        variable = expression.variable
        return f"stack_slot:SS:BP{variable.offset:+#x}:size{variable.size}"
    raise TypeError(type(expression).__name__)


def _surface(codegen: _Codegen, *, forwarded: bool) -> CStatements:
    lhs = CVariable(
        SimStackVariable(-1 if not forwarded else 4, 1, base="bp", name="a"),
        variable_type=SimTypeChar(True),
        codegen=codegen,
    )
    rhs = CVariable(
        SimStackVariable(-2 if not forwarded else 6, 1, base="bp", name="b"),
        variable_type=SimTypeChar(False),
        codegen=codegen,
    )
    condition = CBinaryOp(
        "CmpLT",
        lhs,
        rhs,
        codegen=codegen,
        tags={"ins_addr": _JCC, "vex_block_addr": 0x1000, "inertia_structuring_condition_cfg_materialized_8616": True},
    )
    body = CStatements([CAssignment(lhs, rhs, codegen=codegen)], codegen=codegen)
    return CStatements(
        [CIfElse([(condition, body)], else_node=None, cstyle_ifs=True, codegen=codegen)], codegen=codegen
    )


def _report(codegen: _Codegen, *, forwarded: bool) -> object:
    expected = "CmpGE(stack_slot:SS:BP-0x1:size1,stack_slot:SS:BP-0x2:size1)"
    return vbc.validate_materialized_branch_conditions_8616(
        codegen,
        _surface(codegen, forwarded=forwarded),
        condition_fingerprint=_surface_fingerprint,
        condition_ir_fingerprint=lambda _condition: expected,
    )


def test_surface_reading_the_copied_sources_passes_only_through_the_stack_copy_proof() -> None:
    codegen = _Codegen(_fact())
    codegen._inertia_direct_stack_move_evidence_8616 = _codegen(
        inventory=None, copies=(_COPY_A, _COPY_B)
    )._inertia_direct_stack_move_evidence_8616
    codegen._inertia_direct_stack_write_inventory_8616 = _inventory()

    report = _report(codegen, forwarded=True)

    assert report.passed
    assert _report(_Codegen(_fact()), forwarded=True).passed is False


def test_refused_copy_is_named_in_the_issue_token() -> None:
    issue = vbc.BranchConditionIssue8616(
        vbc.BranchConditionIssueKind8616.PREDICATE_MISMATCH,
        _JCC,
        stack_copy_causes=(
            vbc.StackSlotCopyProofKind8616.WRITE_BEFORE_USE,
            vbc.StackSlotCopyProofKind8616.NO_SLOT_COPY,
        ),
    )

    assert issue.token().endswith(":stack_copy=write_before_use,no_slot_copy")
    assert (
        "stack_copy"
        not in vbc.BranchConditionIssue8616(vbc.BranchConditionIssueKind8616.PREDICATE_MISMATCH, _JCC).token()
    )
