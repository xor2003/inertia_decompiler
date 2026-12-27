"""Runtime register projections retain instruction provenance and update timing."""

from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import CAssignment, CBinaryOp, CConstant, CStatements, CVariable
from angr.rustylib.ailment import Tags
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimRegisterVariable

from inertia.ir.condition_ir import ConditionIR
from inertia.ir.core import IRValue, MemSpace
from inertia.lowering.gp_register_state import runtime_gp_state_expr_8616
from inertia.postprocess.decompiler_postprocess_jcc import _register_exprs_by_ins_addr_8616 as jcc_register_exprs
from inertia.postprocess.decompiler_postprocess_typed_conditions import _register_exprs_by_ins_addr_8616
from inertia.structuring.condition_lowering import materialize_same_block_register_projection_8616
from tests.structuring.test_x86_16_structuring_condition_materialization import _Codegen

WORD_MASK = 0xFFFF

@pytest.mark.parametrize("tag_type", [dict, Tags])
@pytest.mark.parametrize("invalid_evidence", [None, "ordinary_memory", "different_block", "later_write"])
def test_runtime_counter_condition_reads_stored_value(tag_type, invalid_evidence):
    """Read the updated low word once, with genuine tags and owned storage only."""
    codegen = _Codegen()
    destination = runtime_gp_state_expr_8616("ecx", codegen=codegen, function_addr=0x1000)
    if invalid_evidence == "ordinary_memory":
        destination.variable.category = None
    update = CAssignment(
        destination,
        CBinaryOp("Sub", destination, CConstant(1, SimTypeShort(False), codegen=codegen), codegen=codegen),
        codegen=codegen,
        tags=tag_type({
            "ins_addr": 0x100D if invalid_evidence == "later_write" else 0x100B,
            "vex_block_addr": 0x1003 if invalid_evidence == "different_block" else 0x1008,
        }),
    )
    codegen.cfunc = SimpleNamespace(addr=0x1000, statements=CStatements([update], codegen=codegen))
    operand = IRValue(MemSpace.REG, name="cx", offset=4, size=2)
    condition = ConditionIR(
        op="nonzero", lhs=operand, rhs=None, width_bits=16,
        source=("test", "jne"), src_insn=0x100C, block_addr=0x1008,
        producer_insn=0x100B, operand_bind_insn=0x100C,
        taken_target=0x1003, fallthrough_target=0x100E,
        producer_semantics=("dec_reg16", "cx", 1),
    )
    result = materialize_same_block_register_projection_8616(operand, condition, codegen.project, codegen)
    if invalid_evidence is not None:
        assert result.expression is None
        return
    expression = result.expression
    assert isinstance(expression, CBinaryOp)
    assert expression.op == "And"
    assert expression.lhs is destination
    assert expression.lhs is not update.rhs
    assert expression.rhs.value == WORD_MASK
    assert result.stats.materialized_count == 1


@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("kind", ["self", "distinct_version", "later_write"])
def test_local_register_condition_never_replays_a_completed_update(nested, kind):
    """Read the exact changed local once, preserving inputs belonging to a different definition."""
    codegen = _Codegen()
    offset, size = codegen.project.arch.registers["dx"]
    word = SimTypeShort(False)
    register = SimRegisterVariable(offset, size, ident=1, region=0x1000)
    other = SimRegisterVariable(offset, size, ident=2, region=0x1000)
    destination = CVariable(register, variable_type=word, codegen=codegen)
    source = CVariable(other if kind == "distinct_version" else register, variable_type=word, codegen=codegen)
    rhs = CBinaryOp("Add", source, CConstant(1, word, codegen=codegen), codegen=codegen)
    if nested:
        rhs = CBinaryOp("Add", rhs, CVariable(other, variable_type=word, codegen=codegen), codegen=codegen)
    site = 0x100E if kind == "later_write" else 0x100B
    update = CAssignment(destination, rhs, codegen=codegen, tags=Tags({"ins_addr": site, "vex_block_addr": 0x1008}))
    codegen.cfunc = SimpleNamespace(addr=0x1000, statements=CStatements([update], codegen=codegen))
    operand = IRValue(MemSpace.REG, name="dx", offset=offset, size=size)
    condition = ConditionIR(
        op="slt", lhs=operand, rhs=IRValue(MemSpace.REG, name="si", size=2), width_bits=16,
        source=("cmp", "jl"), src_insn=0x100D, block_addr=0x1008, producer_insn=0x100C,
    )
    result = materialize_same_block_register_projection_8616(operand, condition, codegen.project, codegen)
    if kind == "later_write":
        assert result.expression is None
        return
    expected = destination if kind == "self" else rhs
    # All guard consumers must use the same representation of the stored value.
    candidates = _register_exprs_by_ins_addr_8616(codegen, codegen.project)
    jcc = jcc_register_exprs(SimpleNamespace(cfunc=codegen.cfunc.statements), codegen.project)
    key = site, "dx", size
    assert result.expression is candidates[key] is expected
    assert jcc[key] is expected
    assert result.stats.classified_fact_count == result.stats.materialized_count == 1
