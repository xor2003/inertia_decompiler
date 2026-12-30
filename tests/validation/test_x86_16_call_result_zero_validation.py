"""Result-zero validation must consume the exact arithmetic producer."""

from dataclasses import replace
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CITE,
    CAssignment,
    CBinaryOp,
    CConstant,
    CExpression,
    CFunctionCall,
    CMultiStatementExpression,
    CStatements,
    CUnaryOp,
    CVariable,
)
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimStackVariable, SimTemporaryVariable

from inertia.alias.call_stack_positions import CallStackPosition8616
from inertia.ir.condition_ir import ConditionIR
from inertia.ir.condition_zero_input import project_register_zero_input_8616
from inertia.ir.core import IRValue, MemSpace
from inertia.lowering.call_stack_input_contracts import (
    CALL_STACK_INPUT_BINDING_TAG_8616,
    CallStackInputBinding8616,
    call_stack_value_size_8616,
)
from inertia.semantics.callsite_summary import (
    CallsiteReturnUseKind8616,
    CallsiteSummary8616,
    bind_structured_callsite_identity_8616,
)
from inertia.validation.validation_branch_conditions import (
    BranchConditionIssue8616,
    BranchConditionIssueKind8616,
    CallReturnProofGate8616,
    _call_return_proof_gate_8616,
    _proven_call_return_condition_8616,
    _proven_stored_call_return_condition_8616,
)
from tests.structuring.test_x86_16_call_return_conditions import _summary, _surface


def _bound_inc_fact(summary: CallsiteSummary8616) -> ConditionIR:
    """Build the fact of ``inc ax; jne`` over one call's returned AX."""
    return ConditionIR(
        "nonzero", IRValue(MemSpace.REG, name="ax", offset=8, size=2),
        width_bits=16, src_insn=0x100AC, block_addr=summary.return_addr,
        producer_insn=0x100AB, operand_bind_insn=0x100AC,
        producer_semantics=("inc_reg16", "ax", 1),
    )


def _context_wrapper(codegen: object, call: CFunctionCall, *, marked: bool = True) -> CMultiStatementExpression:
    """Build the owned call-context shape: argument, SP in, result, SP out."""
    # The owner's construction form: temporaries typed exactly as the call's
    # own (arch-attached) return type, no unified alias on exact storage.
    word = call.type
    size = call_stack_value_size_8616(word)
    assert size is not None
    argument = CVariable(SimTemporaryVariable(1, size), variable_type=word, codegen=codegen)
    entry = CVariable(SimTemporaryVariable(2, size), variable_type=word, codegen=codegen)
    result = CVariable(SimTemporaryVariable(3, size), variable_type=word, codegen=codegen)
    call.args = [argument]
    statements = CStatements(
        [
            CAssignment(argument, CConstant(0xFFFC, word, codegen=codegen), codegen=codegen),
            CAssignment(entry, CConstant(0, word, codegen=codegen), codegen=codegen),
            CAssignment(result, call, codegen=codegen),
            CAssignment(entry, CConstant(2, word, codegen=codegen), codegen=codegen),
        ],
        codegen=codegen,
    )
    tags = {}
    if marked:
        tags[CALL_STACK_INPUT_BINDING_TAG_8616] = CallStackInputBinding8616(
            authority=CallStackPosition8616(
                function_addr=0x10080, block_addr=0x100A3, instruction_index=0,
                callsite_addr=0x100A3, target_addr=0x10010, return_addr=0x100A6,
                return_frame_bytes=2, caller_before_offset=2, callee_entry_offset=0, caller_after_offset=2,
            ),
            entry_tmp_id=2, argument_tmp_ids=(1,), result_tmp_id=3,
        )
    return CMultiStatementExpression(statements, result, codegen=codegen, tags=tags)


@pytest.mark.parametrize("marked", [True, False])
def test_call_return_proof_binds_only_the_owned_context_wrapper(marked: bool) -> None:
    """The call-context wrapper compares as its saved call result; no other wrapper does."""
    _, codegen, _ = _surface()
    summary = _summary()
    call = CFunctionCall("unlabelled", None, [], codegen=codegen)
    bind_structured_callsite_identity_8616(call, summary)
    codegen._inertia_callsite_summaries = {id(call): summary}
    codegen.project = SimpleNamespace(arch=codegen.project.arch)
    fact = _bound_inc_fact(summary)
    candidate = CBinaryOp(
        "CmpNE",
        _context_wrapper(codegen, call, marked=marked),
        CConstant(0xFFFF, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )
    gate = _call_return_proof_gate_8616(codegen, fact, candidate)
    expected = CallReturnProofGate8616.PROVEN if marked else CallReturnProofGate8616.OPERANDS
    assert gate is expected


def test_invalid_fingerprint_issue_names_the_refusing_gate() -> None:
    """An unfingerprintable fact surfaces with the typed cause of its refused proof."""
    bare = BranchConditionIssue8616(BranchConditionIssueKind8616.INVALID_FINGERPRINT, 0x2087)
    caused = BranchConditionIssue8616(
        BranchConditionIssueKind8616.INVALID_FINGERPRINT, 0x2087,
        cause=CallReturnProofGate8616.OPERANDS,
    )
    assert bare.token() == "branch-condition:invalid-fingerprint:jcc=0x2087:matches=0"
    assert caused.token().endswith(":cause=operands")


@pytest.mark.parametrize("corruption,gate", [
    (None, CallReturnProofGate8616.PROVEN),
    ("constant", CallReturnProofGate8616.CONSTANT_MISMATCH),
    ("register", CallReturnProofGate8616.FACT_FAMILY),
    ("width", CallReturnProofGate8616.FACT_FAMILY),
    ("amount", CallReturnProofGate8616.FACT_FAMILY),
    ("binding", CallReturnProofGate8616.FACT_FAMILY),
    ("producer", CallReturnProofGate8616.FACT_FAMILY),
    ("block", CallReturnProofGate8616.RETURN_ADDRESS),
    ("candidate", CallReturnProofGate8616.CANDIDATE_SHAPE),
])
def test_call_return_proof_gate_names_the_first_refusing_gate(corruption, gate):
    """A refusal carries its typed cause; the boolean proof keeps its contract."""
    _, codegen, _ = _surface()
    summary = _summary()
    call = CFunctionCall("unlabelled", None, [], codegen=codegen)
    bind_structured_callsite_identity_8616(call, summary)
    codegen._inertia_callsite_summaries = {id(call): summary}
    codegen.project = SimpleNamespace(arch=codegen.project.arch)
    fact = ConditionIR(
        "nonzero", IRValue(MemSpace.REG, name="ax", offset=8, size=2),
        width_bits=16, src_insn=0x100AC, block_addr=summary.return_addr,
        producer_insn=0x100AB, operand_bind_insn=0x100AC,
        producer_semantics=("inc_reg16", "ax", 1),
    )
    if corruption == "constant":
        constant = 0
    elif corruption == "register":
        fact, constant = replace(fact, producer_semantics=("inc_reg16", "bx", 1)), 0xFFFF
    elif corruption == "width":
        fact, constant = replace(fact, width_bits=32), 0xFFFF
    elif corruption == "amount":
        fact, constant = replace(fact, producer_semantics=("inc_reg16", "ax", 2)), 0xFFFF
    elif corruption == "binding":
        fact, constant = replace(fact, operand_bind_insn=None), 0xFFFF
    elif corruption == "producer":
        fact, constant = replace(fact, producer_semantics=("opaque", "ax", 1)), 0xFFFF
    elif corruption == "block":
        assert summary.return_addr is not None
        fact, constant = replace(fact, block_addr=summary.return_addr + 4), 0xFFFF
    else:
        constant = 0xFFFF
    candidate = CBinaryOp(
        "CmpNE", call, CConstant(constant, SimTypeShort(False), codegen=codegen), codegen=codegen,
    )
    if corruption == "candidate":
        candidate = call
    assert _call_return_proof_gate_8616(codegen, fact, candidate) is gate
    assert _proven_call_return_condition_8616(codegen, fact, candidate) is (gate is CallReturnProofGate8616.PROVEN)


@pytest.mark.parametrize("operation,constant", [("dec_reg16", 1), ("inc_reg16", 0xffff)])
@pytest.mark.parametrize("corruption", [None, "constant", "register", "width", "amount", "binding", "producer"])
def test_call_result_zero_requires_exact_producer(operation, constant, corruption):
    _, codegen, _ = _surface()
    summary = _summary()
    call = CFunctionCall("unlabelled", None, [], codegen=codegen)
    bind_structured_callsite_identity_8616(call, summary)
    codegen._inertia_callsite_summaries = {id(call): summary}
    codegen.project = SimpleNamespace(arch=codegen.project.arch)
    fact = ConditionIR(
        "nonzero", IRValue(MemSpace.REG, name="ax", offset=8, size=2),
        width_bits=16, src_insn=0x100AC, block_addr=summary.return_addr,
        producer_insn=0x100AB, operand_bind_insn=0x100AC,
        producer_semantics=(operation, "ax", 1),
    )
    if corruption == "constant":
        constant = 0
    elif corruption == "register":
        fact = replace(fact, producer_semantics=(operation, "bx", 1))
    elif corruption == "width":
        fact = replace(fact, width_bits=32)
    elif corruption == "amount":
        fact = replace(fact, producer_semantics=(operation, "ax", 2))
    elif corruption == "binding":
        fact = replace(fact, operand_bind_insn=None)
    elif corruption == "producer":
        fact = replace(fact, producer_semantics=("opaque", "ax", 1))
    candidate = CBinaryOp("CmpNE", call, CConstant(constant, SimTypeShort(False), codegen=codegen), codegen=codegen)
    assert _proven_call_return_condition_8616(codegen, fact, candidate) is (corruption is None)


@pytest.mark.parametrize("operation,delta", [("inc_reg16", 1), ("dec_reg16", -1)])
@pytest.mark.parametrize("predicate", ["zero", "nonzero"])
def test_input_projection_matches_every_word_result(operation, delta, predicate):
    register = IRValue(MemSpace.REG, name="ax", offset=8, size=2)
    fact = ConditionIR(
        predicate, register, width_bits=16, src_insn=0x1235,
        producer_insn=0x1234, operand_bind_insn=0x1235,
        producer_semantics=(operation, "ax", 1),
    )
    projection = project_register_zero_input_8616(fact)
    assert projection is not None
    assert projection.register is register
    assert fact.producer_semantics == (operation, "ax", 1)
    for value in range(0x10000):
        result_is_zero = ((value + delta) & 0xffff) == 0
        input_matches = value == projection.constant
        assert result_is_zero == input_matches


def _negated_candidates_8616(codegen: object, operand: CExpression) -> dict:
    """Build negated shapes over one call result: the guard clause of CMP16 main and its refusals."""
    word = SimTypeShort(False)
    constant = CConstant(0xFFFF, word, codegen=codegen)
    equal = CBinaryOp("CmpEQ", operand, constant, codegen=codegen)
    zero = CConstant(0, word, codegen=codegen)
    one = CConstant(1, word, codegen=codegen)
    return {
        "inverse-arms": CITE(equal, zero, one, codegen=codegen),
        "direct-arms": CITE(equal, one, zero, codegen=codegen),
        "same-arms": CITE(equal, one, one, codegen=codegen),
        "effect-arm": CITE(equal, operand, zero, codegen=codegen),
        "wrong-comparison": CITE(CBinaryOp("CmpEQ", operand, zero, codegen=codegen), zero, one, codegen=codegen),
        "guard-clause": CUnaryOp("Not", CBinaryOp("CmpNE", operand, constant, codegen=codegen), codegen=codegen),
        "twice-negated": CUnaryOp("Not", CUnaryOp("Not", equal, codegen=codegen), codegen=codegen),
        "negated-ordering": CUnaryOp("Not", CBinaryOp("CmpLT", operand, constant, codegen=codegen), codegen=codegen),
        "negated-other-constant": CUnaryOp(
            "Not", CBinaryOp("CmpNE", operand, CConstant(0, word, codegen=codegen), codegen=codegen), codegen=codegen,
        ),
        "negated-call": CUnaryOp("Not", operand, codegen=codegen),
        "bitwise-negated-call": CUnaryOp("BitwiseNeg", equal, codegen=codegen),
    }


@pytest.mark.parametrize("wrapped", [False, True], ids=["bare-call", "context-wrapper"])
@pytest.mark.parametrize(
    "shape,gate",
    [
        ("guard-clause", CallReturnProofGate8616.PROVEN),
        ("twice-negated", CallReturnProofGate8616.PROVEN),
        ("inverse-arms", CallReturnProofGate8616.PROVEN),
        ("direct-arms", CallReturnProofGate8616.PROVEN),
        ("same-arms", CallReturnProofGate8616.CANDIDATE_SHAPE),
        ("effect-arm", CallReturnProofGate8616.CANDIDATE_SHAPE),
        ("wrong-comparison", CallReturnProofGate8616.CONSTANT_MISMATCH),
        ("negated-ordering", CallReturnProofGate8616.CANDIDATE_SHAPE),
        ("negated-other-constant", CallReturnProofGate8616.CONSTANT_MISMATCH),
        ("negated-call", CallReturnProofGate8616.CANDIDATE_SHAPE),
        ("bitwise-negated-call", CallReturnProofGate8616.CANDIDATE_SHAPE),
    ],
)
def test_call_return_proof_reads_a_logically_negated_comparison(wrapped: bool, shape: str, gate: CallReturnProofGate8616) -> None:
    """A guard clause tests ``!(call != c)``: the same result against the same constant, negated.

    The negation changes which way the branch goes, which the CFG owns; the
    proof reads what is compared. Any other shape keeps its typed refusal.
    """
    _, codegen, _ = _surface()
    summary = _summary()
    call = CFunctionCall("unlabelled", None, [], codegen=codegen)
    bind_structured_callsite_identity_8616(call, summary)
    codegen._inertia_callsite_summaries = {id(call): summary}
    codegen.project = SimpleNamespace(arch=codegen.project.arch)
    candidate = _negated_candidates_8616(codegen, _context_wrapper(codegen, call) if wrapped else call)[shape]

    assert _call_return_proof_gate_8616(codegen, _bound_inc_fact(summary), candidate) is gate
    assert _proven_call_return_condition_8616(codegen, _bound_inc_fact(summary), candidate) is (gate is CallReturnProofGate8616.PROVEN)


def test_stored_call_return_condition_reads_its_negated_comparison() -> None:
    """A guard clause over the stack slot that holds a call's result is the same stored comparison."""
    _, codegen, _ = _surface()
    summary = replace(
        _summary(), return_use_kind=CallsiteReturnUseKind8616.VALUE,
        return_store_destination=("bp", -4), return_store_width=2,
    )
    codegen._inertia_callsite_summary_inventory_8616 = {summary.callsite_addr: summary}
    slot = CVariable(SimStackVariable(-4, 2, base="bp"), codegen=codegen)
    plain = CBinaryOp("CmpEQ", slot, CConstant(1, SimTypeShort(False), codegen=codegen), codegen=codegen)
    fact = _bound_inc_fact(summary)

    assert _proven_stored_call_return_condition_8616(codegen, fact, plain)
    assert _proven_stored_call_return_condition_8616(codegen, fact, CUnaryOp("Not", plain, codegen=codegen))
