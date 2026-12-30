from __future__ import annotations

from types import SimpleNamespace

import capstone
import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CConstant,
    CFunctionCall,
    CStatements,
    CVariable,
)
from angr.sim_type import SimTypeLong, SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable, SimTemporaryVariable

import inertia.semantics.register_source_block_inventory as register_inventory_owner
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.ir.condition_ir import ConditionIR
from inertia.ir.core import (
    SEGMENTED_LOAD_ADDRESS_TAG_8616,
    IRBinaryValue,
    IRCondition,
    IRValue,
    MemSpace,
)
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.semantics.register_source_block_inventory import (
    RegisterSourceBlockEvidence8616,
    RegisterSourceBlockInventory8616,
)
from inertia.structuring.condition_lowering import (
    SameBlockRegisterProjectionVerdict8616,
    condition_origin_tags_8616,
    lower_ir_value_to_c_expr_8616,
    materialize_reaching_register_projection_8616,
)
from inertia.structuring.condition_materialization import (
    materialize_condition_ir_expression_8616,
)

INDEXED_DATA_OFFSET = 0xB4C

class _Codegen:
    def __init__(self, project):
        self._next_idx = 0
        self.project = project
        self.cstyle_null_cmp = False

    def next_idx(self, _name):
        self._next_idx += 1
        return self._next_idx
    def next_node_idx(self) -> int:
        return self.next_idx("")
    def next_ident(self, name: str) -> str:
        return name


def test_condition_origin_tags_preserve_branch_provenance():
    condition = ConditionIR(
        op="ne",
        lhs=IRValue(MemSpace.SS, name="bp", offset=4, size=2),
        rhs=IRValue(MemSpace.CONST, const=0, size=2),
        src_insn=0x100F,
        block_addr=0x1009,
        producer_insn=0x100B,
    )

    assert condition_origin_tags_8616(condition) == {
        "typed_condition": True,
        "ins_addr": 0x100F,
        "vex_block_addr": 0x1009,
        "condition_producer_insn": 0x100B,
    }


def test_condition_origin_tags_keep_ircondition_fallback_minimal():
    condition = IRCondition(
        op="ne",
        args=(
            IRValue(MemSpace.SS, name="bp", offset=4, size=2),
            IRValue(MemSpace.CONST, const=0, size=2),
        ),
    )

    assert condition_origin_tags_8616(condition) == {"typed_condition": True}


@pytest.mark.parametrize("load_address", [0x1030, None])
def test_stack_condition_keeps_operand_provenance_distinct_from_branch(load_address):
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _Codegen(project)
    condition = ConditionIR(
        op="ne",
        lhs=IRValue(MemSpace.SS, name="bp", offset=-2, size=2,
                    memory_access_size=2, memory_access_insn=load_address),
        rhs=IRValue(MemSpace.CONST, const=0, size=2),
        src_insn=0x1043,
        block_addr=0x1030,
        producer_insn=0x1040,
    )
    expression = materialize_condition_ir_expression_8616(project, codegen, condition)
    assert expression is not None
    assert expression.tags["ins_addr"] == condition.src_insn
    if load_address is None:
        assert "inertia_source_instruction_addrs" not in expression.lhs.tags
    else:
        assert expression.lhs.tags["inertia_source_instruction_addrs"] == (load_address,)


def test_materialized_segmented_condition_preserves_operand_access_provenance():
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _Codegen(project)
    condition = ConditionIR(
        op="sle",
        lhs=IRValue(
            MemSpace.DS,
            offset=0x134,
            size=2,
            memory_access_insn=0x103E,
        ),
        rhs=IRValue(MemSpace.CONST, const=0, size=2),
        src_insn=0x1043,
        block_addr=0x103E,
        producer_insn=0x1040,
    )

    expression = materialize_condition_ir_expression_8616(project, codegen, condition)

    assert expression is not None
    helpers = [
        node
        for node in _iter_c_nodes_deep_8616(expression)
        if isinstance(node, CFunctionCall)
        and SEGMENTED_LOAD_ADDRESS_TAG_8616 in node.tags
    ]
    assert len(helpers) == 1
    assert helpers[0].tags["inertia_source_instruction_addrs"] == (0x103E,)


@pytest.mark.parametrize("load_address", [0x1030, None])
def test_direct_stack_value_lowering_preserves_only_supplied_provenance(load_address):
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _Codegen(project)
    operand = IRValue(MemSpace.SS, name="bp", offset=-2, size=2,
                      memory_access_insn=load_address)
    expression = lower_ir_value_to_c_expr_8616(operand, project, codegen)
    assert expression is not None
    expected = () if load_address is None else (load_address,)
    assert expression.tags.get("inertia_source_instruction_addrs", ()) == expected


def test_materialized_segmented_condition_refuses_branch_only_provenance():
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _Codegen(project)
    condition = ConditionIR(
        op="sle",
        lhs=IRValue(MemSpace.DS, offset=0x134, size=2),
        rhs=IRValue(MemSpace.CONST, const=0, size=2),
        src_insn=0x1043,
        block_addr=0x103E,
        producer_insn=0x1040,
    )

    expression = materialize_condition_ir_expression_8616(project, codegen, condition)

    assert expression is not None
    helper = next(
        node
        for node in _iter_c_nodes_deep_8616(expression)
        if isinstance(node, CFunctionCall)
        and SEGMENTED_LOAD_ADDRESS_TAG_8616 in node.tags
    )
    assert "inertia_source_instruction_addrs" not in helper.tags


def test_materialized_indexed_segmented_condition_keeps_address_and_access():
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _Codegen(project)
    condition = ConditionIR(
        op="sgt",
        lhs=IRValue(
            MemSpace.DS,
            offset=INDEXED_DATA_OFFSET,
            size=1,
            index=IRValue(MemSpace.SS, name="bp", offset=-4, size=2),
            index_shift=1,
            memory_access_size=1,
            memory_access_insn=0x10AC8,
        ),
        rhs=IRValue(MemSpace.CONST, const=0, size=1),
        src_insn=0x10ACB,
        block_addr=0x10AC8,
        producer_insn=0x10AC9,
    )

    expression = materialize_condition_ir_expression_8616(project, codegen, condition)

    assert expression is not None
    helper = next(
        node
        for node in _iter_c_nodes_deep_8616(expression)
        if isinstance(node, CFunctionCall)
        and SEGMENTED_LOAD_ADDRESS_TAG_8616 in node.tags
    )
    address = helper.tags[SEGMENTED_LOAD_ADDRESS_TAG_8616]
    assert address.offset == INDEXED_DATA_OFFSET
    assert address.size == 1
    assert helper.tags["inertia_source_instruction_addrs"] == (0x10AC8,)


REACH_FUNC_ADDR = 0x2000
REACH_CALLSITE = 0x2000
REACH_BLOCK = 0x2003
REACH_PRODUCER = 0x2003
REACH_SRC = 0x2006


def _reach_decoded_block(address, predecessors, data):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    decoder.detail = True
    return RegisterSourceBlockEvidence8616(
        address,
        predecessors,
        tuple(
            SimpleNamespace(address=insn.address, mnemonic=insn.mnemonic, insn=insn)
            for insn in decoder.disasm(data, address)
        ),
    )


def _install_reach_inventory(monkeypatch, project, codegen, blocks, function_addr=REACH_FUNC_ADDR):
    evidence = tuple(_reach_decoded_block(*block) for block in blocks)
    count = len(evidence)
    inventory = RegisterSourceBlockInventory8616(
        function_addr, evidence, count, count, count, count, 0,
    )
    monkeypatch.setattr(
        register_inventory_owner,
        "collect_register_source_block_inventory_8616",
        lambda _function: inventory,
    )
    function = SimpleNamespace(addr=function_addr)
    project.kb = SimpleNamespace(
        functions=SimpleNamespace(function=lambda **_kw: function)
    )


def _temporary(codegen, tmp_id=4):
    return CVariable(
        SimTemporaryVariable(tmp_id, 2),
        variable_type=SimTypeShort(signed=False),
        codegen=codegen,
    )


def _word_insert_assignment(codegen, value, *, ins_addr, block_addr, variable=None):
    variable = variable or SimRegisterVariable(0, 4)
    preserved = CBinaryOp(
        "And",
        CVariable(variable, variable_type=SimTypeLong(signed=False), codegen=codegen),
        CConstant(0xFFFF0000, SimTypeLong(signed=False), codegen=codegen),
        codegen=codegen,
    )
    inserted = CBinaryOp(
        "And",
        value,
        CConstant(0xFFFF, SimTypeLong(signed=False), codegen=codegen),
        codegen=codegen,
    )
    return CAssignment(
        CVariable(variable, variable_type=SimTypeLong(signed=False), codegen=codegen),
        CBinaryOp("Or", preserved, inserted, codegen=codegen),
        codegen=codegen,
        tags={"ins_addr": ins_addr, "vex_block_addr": block_addr},
    )


def _reach_codegen(project, statements=()):
    codegen = _Codegen(project)
    codegen.cfunc = SimpleNamespace(
        addr=REACH_FUNC_ADDR,
        statements=CStatements(tuple(statements), codegen=codegen),
    )
    return codegen


def _reach_condition(operand_name="ax", size=2, producer=REACH_PRODUCER):
    return ConditionIR(
        "eq",
        IRValue(MemSpace.REG, name=operand_name, size=size),
        IRValue(MemSpace.CONST, const=897, size=2),
        width_bits=16,
        src_insn=REACH_SRC,
        block_addr=REACH_BLOCK,
        producer_insn=producer,
    )


def test_reaching_projection_binds_captured_call_result(monkeypatch):
    """A call-result word insert reaching the producer binds the capture temp."""
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    captured = _temporary(codegen)
    assignment = _word_insert_assignment(
        codegen, captured, ins_addr=REACH_CALLSITE, block_addr=REACH_FUNC_ADDR,
    )
    codegen.cfunc.statements = CStatements((assignment,), codegen=codegen)
    _install_reach_inventory(
        monkeypatch, project, codegen,
        (
            (REACH_FUNC_ADDR, (), b"\xe8\x00\x00"),
            (REACH_BLOCK, (REACH_FUNC_ADDR,), b"\x3d\x81\x03\x74\x05"),
        ),
    )
    condition = _reach_condition()

    result = materialize_reaching_register_projection_8616(
        IRValue(MemSpace.REG, name="ax", size=2),
        condition,
        project,
        codegen,
    )

    assert result.expression is captured
    assert not any(
        isinstance(node, CFunctionCall)
        for node in _iter_c_nodes_deep_8616(result.expression)
    )

    expression = materialize_condition_ir_expression_8616(project, codegen, condition)
    assert expression is not None
    assert expression.op == "CmpEQ"
    assert expression.lhs is captured
    assert expression.rhs.value == 897


def test_reaching_projection_keeps_wide_temporary_word_mask(monkeypatch):
    """An AX condition observes low 16 bits of a wider captured result."""
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    captured = CVariable(
        SimTemporaryVariable(4, 4), variable_type=SimTypeLong(signed=False), codegen=codegen,
    )
    assignment = _word_insert_assignment(
        codegen, captured, ins_addr=REACH_CALLSITE, block_addr=REACH_FUNC_ADDR,
    )
    codegen.cfunc.statements = CStatements((assignment,), codegen=codegen)
    _install_reach_inventory(
        monkeypatch, project, codegen,
        (
            (REACH_FUNC_ADDR, (), b"\xe8\x00\x00"),
            (REACH_BLOCK, (REACH_FUNC_ADDR,), b"\x3d\x81\x03\x74\x05"),
        ),
    )
    expression = materialize_condition_ir_expression_8616(project, codegen, _reach_condition())
    assert expression is not None and expression.op == "CmpEQ"
    masked = expression.lhs
    assert isinstance(masked, CBinaryOp) and masked.op == "And"
    assert masked.lhs is captured and masked.rhs.value == 0xFFFF
    for value in (0, 897, 65536 + 897, 0xFFFFFFFF):
        assert ((value & masked.rhs.value) == expression.rhs.value) == ((value & 0xFFFF) == 897)


def test_reaching_projection_refuses_full_ax_clobber(monkeypatch):
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    captured = _temporary(codegen)
    codegen.cfunc.statements = CStatements(
        (_word_insert_assignment(codegen, captured, ins_addr=REACH_CALLSITE, block_addr=REACH_FUNC_ADDR),),
        codegen=codegen,
    )
    _install_reach_inventory(
        monkeypatch, project, codegen,
        (
            (REACH_FUNC_ADDR, (), b"\xe8\x00\x00"),
            (REACH_BLOCK, (REACH_FUNC_ADDR,), b"\xb8\x34\x12\x3d\x81\x03\x74\x05"),
        ),
    )
    condition = _reach_condition(producer=REACH_BLOCK + 3)

    result = materialize_reaching_register_projection_8616(
        IRValue(MemSpace.REG, name="ax", size=2), condition, project, codegen,
    )
    assert result.expression is None


def test_reaching_projection_refuses_partial_ax_clobber(monkeypatch):
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    captured = _temporary(codegen)
    codegen.cfunc.statements = CStatements(
        (_word_insert_assignment(codegen, captured, ins_addr=REACH_CALLSITE, block_addr=REACH_FUNC_ADDR),),
        codegen=codegen,
    )
    _install_reach_inventory(
        monkeypatch, project, codegen,
        (
            (REACH_FUNC_ADDR, (), b"\xe8\x00\x00"),
            (REACH_BLOCK, (REACH_FUNC_ADDR,), b"\xb0\x12\x3d\x81\x03\x74\x05"),
        ),
    )
    condition = _reach_condition(producer=REACH_BLOCK + 2)

    result = materialize_reaching_register_projection_8616(
        IRValue(MemSpace.REG, name="ax", size=2), condition, project, codegen,
    )
    assert result.expression is None


def test_reaching_projection_refuses_conflicting_predecessor_definitions(monkeypatch):
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    first = _word_insert_assignment(
        codegen, _temporary(codegen, 4), ins_addr=REACH_CALLSITE, block_addr=REACH_FUNC_ADDR,
    )
    second = _word_insert_assignment(
        codegen, _temporary(codegen, 7), ins_addr=0x3000, block_addr=0x3000,
    )
    codegen.cfunc.statements = CStatements((first, second), codegen=codegen)
    _install_reach_inventory(
        monkeypatch, project, codegen,
        (
            (0x1000, (), b"\x90"),
            (REACH_FUNC_ADDR, (0x1000,), b"\xe8\x00\x00"),
            (0x3000, (0x1000,), b"\xe8\x00\x00"),
            (REACH_BLOCK, (REACH_FUNC_ADDR, 0x3000), b"\x3d\x81\x03\x74\x05"),
        ),
        function_addr=0x1000,
    )
    condition = _reach_condition()

    result = materialize_reaching_register_projection_8616(
        IRValue(MemSpace.REG, name="ax", size=2), condition, project, codegen,
    )
    assert result.expression is None


def test_reaching_projection_refuses_unrepresented_predecessor_write(monkeypatch):
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    codegen.cfunc.statements = CStatements(
        (_word_insert_assignment(codegen, _temporary(codegen), ins_addr=REACH_CALLSITE, block_addr=REACH_FUNC_ADDR),),
        codegen=codegen,
    )
    _install_reach_inventory(
        monkeypatch, project, codegen,
        (
            (0x1000, (), b"\x90"),
            (REACH_FUNC_ADDR, (0x1000,), b"\xe8\x00\x00"),
            (0x3000, (0x1000,), b"\xb8\x99\x00"),
            (REACH_BLOCK, (REACH_FUNC_ADDR, 0x3000), b"\x3d\x81\x03\x74\x05"),
        ),
        function_addr=0x1000,
    )
    condition = _reach_condition()

    result = materialize_reaching_register_projection_8616(
        IRValue(MemSpace.REG, name="ax", size=2), condition, project, codegen,
    )
    assert result.expression is None


def test_reaching_projection_keeps_call_containing_lane_value_in_assignment(monkeypatch):
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    call = CFunctionCall("sub_2000", None, (), codegen=codegen)
    codegen.cfunc.statements = CStatements(
        (_word_insert_assignment(codegen, call, ins_addr=REACH_CALLSITE, block_addr=REACH_FUNC_ADDR),),
        codegen=codegen,
    )
    _install_reach_inventory(
        monkeypatch, project, codegen,
        (
            (REACH_FUNC_ADDR, (), b"\xe8\x00\x00"),
            (REACH_BLOCK, (REACH_FUNC_ADDR,), b"\x3d\x81\x03\x74\x05"),
        ),
    )
    condition = _reach_condition()

    result = materialize_reaching_register_projection_8616(
        IRValue(MemSpace.REG, name="ax", size=2), condition, project, codegen,
    )
    assert isinstance(result.expression, CBinaryOp) and result.expression.op == "And"
    assignment = codegen.cfunc.statements.statements[0]
    assert result.expression.lhs is assignment.lhs
    assert not any(isinstance(node, CFunctionCall) for node in _iter_c_nodes_deep_8616(result.expression))
    assert sum(node is call for node in _iter_c_nodes_deep_8616(assignment)) == 1


def test_reaching_projection_refuses_stale_source_premise(monkeypatch):
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    codegen.cfunc.statements = CStatements(
        (_word_insert_assignment(codegen, _temporary(codegen), ins_addr=0x4000, block_addr=0x4000),),
        codegen=codegen,
    )
    _install_reach_inventory(
        monkeypatch, project, codegen,
        (
            (REACH_FUNC_ADDR, (), b"\xe8\x00\x00"),
            (0x4000, (), b"\x90"),
            (REACH_BLOCK, (REACH_FUNC_ADDR,), b"\x3d\x81\x03\x74\x05"),
        ),
    )
    condition = _reach_condition()

    result = materialize_reaching_register_projection_8616(
        IRValue(MemSpace.REG, name="ax", size=2), condition, project, codegen,
    )
    assert result.expression is None


def test_reaching_projection_refuses_width_mismatch(monkeypatch):
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    codegen.cfunc.statements = CStatements(
        (_word_insert_assignment(codegen, _temporary(codegen), ins_addr=REACH_CALLSITE, block_addr=REACH_FUNC_ADDR),),
        codegen=codegen,
    )
    _install_reach_inventory(
        monkeypatch, project, codegen,
        (
            (REACH_FUNC_ADDR, (), b"\xe8\x00\x00"),
            (REACH_BLOCK, (REACH_FUNC_ADDR,), b"\x3d\x81\x03\x74\x05"),
        ),
    )

    result = materialize_reaching_register_projection_8616(
        IRValue(MemSpace.REG, name="dx", size=2),
        _reach_condition(),
        project,
        codegen,
    )
    assert result.expression is None


def test_reaching_projection_refuses_conflicting_same_addr_ssa(monkeypatch):
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    first = _word_insert_assignment(
        codegen, _temporary(codegen, 4), ins_addr=REACH_CALLSITE, block_addr=REACH_FUNC_ADDR,
    )
    second = _word_insert_assignment(
        codegen, _temporary(codegen, 9), ins_addr=REACH_CALLSITE, block_addr=REACH_FUNC_ADDR,
    )
    codegen.cfunc.statements = CStatements((first, second), codegen=codegen)
    _install_reach_inventory(
        monkeypatch, project, codegen,
        (
            (REACH_FUNC_ADDR, (), b"\xe8\x00\x00"),
            (REACH_BLOCK, (REACH_FUNC_ADDR,), b"\x3d\x81\x03\x74\x05"),
        ),
    )
    condition = _reach_condition()

    result = materialize_reaching_register_projection_8616(
        IRValue(MemSpace.REG, name="ax", size=2), condition, project, codegen,
    )
    assert result.expression is None


@pytest.mark.parametrize("clobber,offset", [(b"", 0), (b"\xb0\x12", 0), (b"", 4)])
def test_reaching_projection_reads_low_word_of_stored_call_once(monkeypatch, clobber, offset):
    """A retained wide call carrier supplies AX only at its unique native definition."""
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    call = CFunctionCall("callee", None, (), codegen=codegen)
    stored = CVariable(SimRegisterVariable(offset, 4), variable_type=SimTypeLong(False), codegen=codegen)
    assignment = CAssignment(stored, call, codegen=codegen,
                             tags={"ins_addr": REACH_CALLSITE, "vex_block_addr": REACH_FUNC_ADDR})
    codegen.cfunc.statements = CStatements((assignment,), codegen=codegen)
    _install_reach_inventory(monkeypatch, project, codegen, (
        (REACH_FUNC_ADDR, (), b"\xe8\x00\x00"),
        (REACH_BLOCK, (REACH_FUNC_ADDR,), clobber + b"\x3d\x81\x03\x74\x05"),
    ))
    result = materialize_reaching_register_projection_8616(
        IRValue(MemSpace.REG, name="ax", size=2),
        _reach_condition(producer=REACH_BLOCK + len(clobber)), project, codegen,
    )
    if clobber or offset:
        assert result.expression is None
        return
    assert isinstance(result.expression, CBinaryOp) and result.expression.op == "And"
    assert result.expression.lhs is stored and result.expression.rhs.value == 0xFFFF
    assert not any(isinstance(node, CFunctionCall) for node in _iter_c_nodes_deep_8616(result.expression))
    assert assignment.rhs is call and codegen.cfunc.statements.statements == (assignment,)


def test_stored_low_word_signed_predicate_ignores_upper_half(monkeypatch):
    """The signed AX view casts masked storage before comparing 0xffff as -1."""
    from dataclasses import replace

    from angr.analyses.decompiler.structured_codegen.c import CTypeCast

    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    stored = CVariable(SimRegisterVariable(0, 4), variable_type=SimTypeLong(False), codegen=codegen)
    assignment = CAssignment(stored, CFunctionCall("callee", None, (), codegen=codegen), codegen=codegen,
                             tags={"ins_addr": REACH_CALLSITE, "vex_block_addr": REACH_FUNC_ADDR})
    codegen.cfunc.statements = CStatements((assignment,), codegen=codegen)
    _install_reach_inventory(monkeypatch, project, codegen, (
        (REACH_FUNC_ADDR, (), b"\xe8\x00\x00"),
        (REACH_BLOCK, (REACH_FUNC_ADDR,), b"\x3d\x00\x00\x7c\x05"),
    ))
    condition = replace(_reach_condition(), op="slt", rhs=IRValue(MemSpace.CONST, const=0, size=2))
    expression = materialize_condition_ir_expression_8616(project, codegen, condition)
    assert expression is not None and expression.op == "CmpLT"
    view = expression.lhs
    assert isinstance(view, CTypeCast) and isinstance(view.dst_type, SimTypeShort) and view.dst_type.signed
    masked = view.expr
    assert isinstance(masked, CBinaryOp) and masked.op == "And"
    assert masked.lhs is stored and masked.rhs.value == 0xFFFF
    for raw in (0xFFFF, 0x1234FFFF, 0xFFFFFFFF):
        word = raw & masked.rhs.value
        signed = word - 0x10000 if word & 0x8000 else word
        assert signed == -1 and signed < 0


@pytest.mark.parametrize("damage", [None, "missing", "partial", "call", "foreign", "late_write", "wrong_region"])
def test_loop_guard_reads_proven_runtime_storage(monkeypatch, damage):
    """A mutable runtime lane joins writes, but never missing or stale effects."""
    from inertia.lowering.gp_register_state import runtime_gp_expression_view_8616, runtime_gp_state_expr_8616

    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    entry, update, compare = REACH_FUNC_ADDR, 0x3100, 0x3200
    first = runtime_gp_state_expr_8616("edx", codegen=codegen, function_addr=entry)
    second = runtime_gp_state_expr_8616("ecx" if damage == "foreign" else "edx", codegen=codegen, function_addr=entry)
    if damage == "wrong_region":
        first.variable.region = entry + 1
        second.variable.region = entry + 1
    statements = [CAssignment(first, CConstant(0, SimTypeLong(False), codegen=codegen),
                             codegen=codegen, tags={"ins_addr": entry, "vex_block_addr": entry})]
    if damage != "missing":
        statements.append(CAssignment(second, CBinaryOp("Add", second, CConstant(1, SimTypeLong(False), codegen=codegen), codegen=codegen),
                                      codegen=codegen, tags={"ins_addr": update, "vex_block_addr": update}))
    codegen.cfunc.statements = CStatements(statements, codegen=codegen)
    update_bytes = {"partial": b"\xfe\xc2", "call": b"\xe8\x00\x00"}.get(damage, b"\x42")
    late = b"\xba\x63\x00" if damage == "late_write" else b""
    _install_reach_inventory(monkeypatch, project, codegen, (
        (entry, (), b"\x31\xd2"),
        (update, (compare,), update_bytes),
        (compare, (entry, update), b"\x3b\x56\x04" + late + b"\x7c\x00"),
    ))
    condition = ConditionIR("slt", IRValue(MemSpace.REG, name="dx", size=2),
                            IRValue(MemSpace.CONST, const=6, size=2), width_bits=16,
                            producer_insn=compare, src_insn=compare + 3 + len(late), block_addr=compare)
    result = materialize_reaching_register_projection_8616(condition.lhs, condition, project, codegen)
    if damage is None:
        assert result.expression is not None
        view = runtime_gp_expression_view_8616(result.expression)
        assert view is not None and view.register_name == "dx"
    else:
        assert result.expression is None


@pytest.mark.parametrize("damage", [None, "missing", "partial", "call", "foreign", "late_write", "split"])
@pytest.mark.parametrize("stack_input", [False, True])
def test_loop_guard_reads_proven_register_local(monkeypatch, damage, stack_input):
    """A mutable register local carries a loop counter under the same coverage proof.

    BC++ keeps the induction variable in a register: one local is assigned by
    the entry clear or stack load and by the body increment, and the header compares it.
    The lane is current at the compare only when those represented writes
    cover every path and nothing else touches the register in between.
    """
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    entry, update, compare = REACH_FUNC_ADDR, 0x3100, 0x3200
    carrier = SimRegisterVariable(8, 2)
    # ``foreign``: the C assigns the increment to another local, leaving the
    # machine write to dx unrepresented. ``split``: a second local version
    # carries the update, so no single storage is current.
    updated = SimRegisterVariable(8, 2, ident=7) if damage == "split" else carrier
    other = SimRegisterVariable(12, 2) if damage == "foreign" else updated
    first = CVariable(carrier, variable_type=SimTypeShort(False), codegen=codegen)
    second = CVariable(other, variable_type=SimTypeShort(False), codegen=codegen)
    initial = (
        CVariable(SimStackVariable(4, 2, base="bp"), variable_type=SimTypeShort(False), codegen=codegen)
        if stack_input else CConstant(0, SimTypeShort(False), codegen=codegen)
    )
    statements = [CAssignment(first, initial,
                             codegen=codegen, tags={"ins_addr": entry, "vex_block_addr": entry})]
    if damage != "missing":
        statements.append(CAssignment(second, CBinaryOp("Add", second, CConstant(1, SimTypeShort(False), codegen=codegen), codegen=codegen),
                                      codegen=codegen, tags={"ins_addr": update, "vex_block_addr": update}))
    codegen.cfunc.statements = CStatements(tuple(statements), codegen=codegen)
    update_bytes = {"partial": b"\xfe\xc2", "call": b"\xe8\x00\x00"}.get(damage, b"\x42")
    late = b"\xba\x63\x00" if damage == "late_write" else b""
    _install_reach_inventory(monkeypatch, project, codegen, (
        (entry, (), b"\x8b\x56\x04" if stack_input else b"\x31\xd2"),
        (update, (compare,), update_bytes),
        (compare, (entry, update), b"\x3b\x56\x04" + late + b"\x7c\x00"),
    ))
    condition = ConditionIR("slt", IRValue(MemSpace.REG, name="dx", size=2),
                            IRValue(MemSpace.SS, name="bp", offset=4, size=2), width_bits=16,
                            producer_insn=compare, src_insn=compare + 3 + len(late), block_addr=compare)
    result = materialize_reaching_register_projection_8616(condition.lhs, condition, project, codegen)
    if damage is not None:
        assert result.expression is None
        return
    assert isinstance(result.expression, CVariable)
    assert result.expression.variable == carrier
    assert result.verdict is SameBlockRegisterProjectionVerdict8616.MATERIALIZED


@pytest.mark.parametrize(
    "operation, producer, damage",
    [
        ("Or", b"\x0b\xd2", None),
        ("And", b"\x23\xd2", None),
        ("Or", b"\x0b\xd1", "other_native_operand"),
        ("Or", b"\x0a\xd2", "partial_native_write"),
        ("Or", b"\x33\xd2", "different_native_op"),
        ("Or", b"\x0b\xd2", "other_operand"),
        ("Or", b"\x0b\xd2", "other_op"),
        ("Or", b"\x0b\xd2", "clobber"),
        ("Or", b"\x0b\xd2", "missing_update"),
        ("Or", b"\x0b\xd2", "unproved_producer"),
    ],
)
def test_loop_guard_reads_live_input_before_logical_self_test(monkeypatch, operation, producer, damage):
    """A hoisted guard must read the updated counter even before its temporary is assigned."""
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    entry, header, update, back = REACH_FUNC_ADDR, 0x3100, 0x3200, 0x3300

    def local(ident):
        return CVariable(SimRegisterVariable(8, 2, ident=ident), variable_type=SimTypeShort(False), codegen=codegen)

    def assign(target, source, address):
        return CAssignment(
            target, source, codegen=codegen, tags={"ins_addr": address, "vex_block_addr": address},
        )

    counter, temporary = local(1), local(2)
    initial = CVariable(SimStackVariable(4, 2, base="bp"), variable_type=SimTypeShort(False), codegen=codegen)
    identity = CBinaryOp(
        "Xor" if damage == "other_op" else operation,
        counter, temporary if damage == "other_operand" else counter, codegen=codegen,
    )
    statements = [assign(counter, initial, entry), assign(temporary, identity, header)]
    if damage != "missing_update":
        decrement = CBinaryOp("Sub", temporary, CConstant(1, SimTypeShort(False), codegen=codegen), codegen=codegen)
        statements.append(assign(counter, decrement, update))
    codegen.cfunc.statements = CStatements(statements, codegen=codegen)
    clobber = b"\x4a" if damage == "clobber" else b""
    _install_reach_inventory(monkeypatch, project, codegen, (
        (entry, (), b"\x8b\x56\x04"),
        (header, (entry, update, back), producer + clobber + b"\x7f\x02"),
        (update, (header,), b"\x4a"),
        (back, (update,), b"\x83\xc3\x02"),
    ))
    semantics = None if damage == "unproved_producer" else (operation.lower() + "_reg_reg16", "dx", "dx")
    condition = ConditionIR(
        "sgt", IRValue(MemSpace.REG, name="dx", size=2), IRValue(MemSpace.CONST, const=0, size=2),
        width_bits=16, producer_insn=header, src_insn=header + len(producer + clobber), block_addr=header,
        producer_semantics=semantics,
    )
    result = materialize_reaching_register_projection_8616(condition.lhs, condition, project, codegen)
    if damage is not None:
        assert result.expression is None
        return
    assert result.verdict is SameBlockRegisterProjectionVerdict8616.MATERIALIZED
    assert result.stats.materialized_count == result.stats.classified_fact_count == 1
    assert result.stats.failure_count == 0
    assert isinstance(result.expression, CVariable)
    # On entry a counter of zero must exit even if the old temporary holds one.
    values = {counter.variable: 0, temporary.variable: 1}
    assert values[result.expression.variable] == 0


def test_masked_register_test_reads_proven_register_local(monkeypatch):
    """The register leaf of ``(reg & mask)`` binds under the same coverage proof.

    BC++ tests a register-carried loop counter in place (``test dx, 1``): the
    register is a leaf of the masked value, not a top-level condition operand,
    and its definitions still join on one register local.
    """
    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    entry, update, compare = REACH_FUNC_ADDR, 0x3100, 0x3200
    carrier = SimRegisterVariable(8, 2)
    counter = CVariable(carrier, variable_type=SimTypeShort(False), codegen=codegen)
    statements = [
        CAssignment(counter, CConstant(0, SimTypeShort(False), codegen=codegen),
                    codegen=codegen, tags={"ins_addr": entry, "vex_block_addr": entry}),
        CAssignment(counter, CBinaryOp("Add", counter, CConstant(1, SimTypeShort(False), codegen=codegen), codegen=codegen),
                    codegen=codegen, tags={"ins_addr": update, "vex_block_addr": update}),
    ]
    codegen.cfunc.statements = CStatements(tuple(statements), codegen=codegen)
    _install_reach_inventory(monkeypatch, project, codegen, (
        (entry, (), b"\x31\xd2"),
        (update, (compare,), b"\x42"),
        (compare, (entry, update), b"\xf7\xc2\x01\x00\x75\x00"),
    ))
    masked = IRBinaryValue(
        op="and",
        lhs=IRValue(MemSpace.REG, name="dx", size=2),
        rhs=IRValue(MemSpace.CONST, const=1, size=2),
        size=2,
    )
    condition = ConditionIR("nonzero", masked, width_bits=16,
                            producer_insn=compare, src_insn=compare + 4, block_addr=compare)

    expression = materialize_condition_ir_expression_8616(project, codegen, condition)

    assert isinstance(expression, CBinaryOp)
    assert expression.op == "CmpNE"
    masked_expression = expression.lhs
    assert isinstance(masked_expression, CBinaryOp)
    assert masked_expression.op == "And"
    assert isinstance(masked_expression.lhs, CVariable)
    assert masked_expression.lhs.variable == carrier


@pytest.mark.parametrize(
    "damage",
    [None, "wrong_register", "wrong_target", "late_write", "not_predecessor", "wrong_mask",
     "wrong_region", "other_end", "after_copy", "unrepresented_update", "no_dephi", "reentered"],
)
def test_loop_entry_register_copy_requires_exact_edge_and_source(monkeypatch, damage):
    """Only the unchanged word copy leading into this pretest can supply its initial SI."""
    from angr.analyses.decompiler.structured_codegen.c import CWhileLoop

    from inertia.lowering.gp_register_state import runtime_gp_expression_view_8616, runtime_gp_state_expr_8616

    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    entry, compare, update = REACH_FUNC_ADDR, REACH_FUNC_ADDR + 32, REACH_FUNC_ADDR + 48
    destination = runtime_gp_state_expr_8616("esi", codegen=codegen, function_addr=entry)
    source = runtime_gp_state_expr_8616(
        "edx" if damage == "wrong_register" else "ecx", codegen=codegen,
        function_addr=entry + (damage == "wrong_region"),
    )

    def masked(value, mask):
        return CBinaryOp("And", value, CConstant(mask, SimTypeLong(False), codegen=codegen), codegen=codegen)

    # MOV SI,CX followed by the only transfer into the loop header.
    prefix = bytes.fromhex("8bf1") + (bytes.fromhex("46") if damage == "late_write" else b"")
    jump_end = entry + len(prefix) + 2
    native = prefix + bytes([0xEB, compare - jump_end + (damage == "wrong_target")])
    word = masked(masked(source, 0xFFFF), 0xFF if damage == "wrong_mask" else 0xFFFF)
    copy = CAssignment(
        destination, CBinaryOp("Or", masked(destination, 0xFFFF0000), word, codegen=codegen),
        codegen=codegen, tags={"dephi": damage != "no_dephi", "ins_addr": jump_end - 1 + (damage == "other_end")},
    )
    increment = CAssignment(
        destination, CBinaryOp("Add", destination, CConstant(1, SimTypeLong(False), codegen=codegen), codegen=codegen),
        codegen=codegen, tags={"ins_addr": update, "vex_block_addr": update},
    )
    loop = CWhileLoop(
        CConstant(1, SimTypeLong(False), codegen=codegen), CStatements([increment], codegen=codegen),
        codegen=codegen, tags={"ins_addr": compare},
    )
    initial = [copy, increment] if damage == "after_copy" else [copy]
    codegen.cfunc.statements = CStatements([CStatements(initial, codegen=codegen), loop], codegen=codegen)
    _install_reach_inventory(monkeypatch, project, codegen, (
        (entry, (update,) if damage == "reentered" else (), native),
        (compare, (update,) if damage == "not_predecessor" else (entry, update), bytes.fromhex("3b7606720b")),
        (update, (compare,), bytes.fromhex("46") if damage != "unrepresented_update" else bytes.fromhex("4646")),
    ))
    condition = ConditionIR(
        "ult", IRValue(MemSpace.REG, name="si", size=2), IRValue(MemSpace.SS, name="bp", offset=6, size=2),
        width_bits=16, producer_insn=compare, src_insn=compare + 3, block_addr=compare,
    )
    result = materialize_reaching_register_projection_8616(condition.lhs, condition, project, codegen)
    if damage is None:
        view = runtime_gp_expression_view_8616(result.expression)
        assert view is not None and view.register_name == "si"
    else:
        assert result.expression is None


@pytest.mark.parametrize("kind", ["near", "host", "narrow", "wide", "signed"])
def test_unsigned_word_guard_uses_guest_near_pointer_offset(kind):
    """Only a proven near pointer supplies the unsigned word compared by the machine."""
    from angr.sim_type import SimTypePointer

    from inertia.lowering.condition_operand_views import materialize_condition_operand_views_8616
    from inertia.lowering.near_pointer_type import SimTypeNearPointer16_8616

    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    pointer_type = SimTypePointer if kind == "host" else SimTypeNearPointer16_8616
    pointer = CVariable(
        SimStackVariable(6, 2, base="bp", name="arg_6"),
        variable_type=pointer_type(SimTypeShort(True)).with_arch(project.arch),
        codegen=codegen,
    )
    bits = {"narrow": 8, "wide": 32}.get(kind, 16)
    fact = ConditionIR(
        "slt" if kind == "signed" else "ult",
        IRValue(MemSpace.REG, name="si", size=bits // 8),
        IRValue(MemSpace.SS, name="bp", offset=6, size=bits // 8),
        width_bits=bits, producer_insn=0x1100, src_insn=0x1103, block_addr=0x1100,
    )
    lhs = CConstant(3, SimTypeShort(False), codegen=codegen)
    expression = CBinaryOp("CmpLT", lhs, pointer, codegen=codegen)
    viewed = materialize_condition_operand_views_8616(expression, fact)
    if kind == "near":
        assert viewed is expression
        assert isinstance(expression.rhs, CFunctionCall)
        assert expression.rhs.callee_target == "PTR_U16"
        assert expression.rhs.args == [pointer]
    else:
        assert viewed is None
        assert expression.lhs is lhs and expression.rhs is pointer


@pytest.mark.parametrize("damage", ["none", "unknown", "overwrite", "wide", "second_call", "call_write"])
def test_runtime_register_guard_requires_proven_call_preservation(monkeypatch, damage):
    """Only an exact call preservation proof lets a retained DI definition reach CMP."""
    from inertia.lowering.gp_register_state import runtime_gp_expression_view_8616, runtime_gp_state_expr_8616
    from inertia.semantics import callsite_register_provenance as provenance
    from inertia.structuring.condition_lowering import build_same_block_register_assignment_index_8616
    from inertia.structuring.condition_register_storage import materialized_register_storage_8616

    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    entry, compare = REACH_FUNC_ADDR, 0x3200
    di = runtime_gp_state_expr_8616("edi", codegen=codegen, function_addr=entry)
    initial = CAssignment(di, CConstant(0, SimTypeLong(False), codegen=codegen), codegen=codegen,
                          tags={"ins_addr": entry, "vex_block_addr": entry})
    stmts = [initial]
    if damage == "call_write":
        stmts.append(CAssignment(di, initial.rhs, codegen=codegen,
                                 tags={"ins_addr": entry + 2, "vex_block_addr": entry}))
    codegen.cfunc.statements = CStatements(stmts, codegen=codegen)
    extra = {"overwrite": "bf4200", "wide": "6689c7", "second_call": "e85000"}.get(damage, "")
    _install_reach_inventory(monkeypatch, project, codegen, (
        (entry, (), bytes.fromhex("31ffe85000")),
        (entry + 5, (entry,), bytes.fromhex("90" + extra)),
        (compare, (entry + 5,), bytes.fromhex("3bc77402")),
    ))

    def preserves(owner, instruction, register, caller_inventory):
        assert owner is project and caller_inventory.function_addr == entry
        assert register == "di"
        return damage != "unknown" and instruction.address == entry + 2

    monkeypatch.setattr(provenance, "_call_instruction_preserves_register_8616", preserves)
    condition = ConditionIR("eq", IRValue(MemSpace.REG, name="ax", size=2),
                            IRValue(MemSpace.REG, name="di", size=2), width_bits=16,
                            producer_insn=compare, src_insn=compare + 2, block_addr=compare)
    expression = materialized_register_storage_8616(
        build_same_block_register_assignment_index_8616(codegen), "di", project.arch.registers["di"][0], 2,
        condition, compare, project, codegen,
    )
    if damage == "none":
        assert expression is not None
        view = runtime_gp_expression_view_8616(expression)
        assert view is not None and view.register_name == "di"
    else:
        assert expression is None


@pytest.mark.parametrize(("encoding", "base", "expected"), [
    ("8d46ec", "ebp", 0xffec),
    ("8d4704", "ebx", 4),
    ("8d46ec", "ebx", None),
    ("8d46ec45", "ebp", None),
    ("8d46ec40", "ebp", None),
    ("8d46ece81000", "ebp", None),
    ("8d56ec", "ebp", None),
    ("8b46ec", "ebp", None),
    ("8d42ec", "ebp", None),
    ("668d46ec", "ebp", None),
])
def test_folded_lea_guard_requires_an_unchanged_runtime_base(monkeypatch, encoding, base, expected):
    """A LEA offset is a wrapping word, never the stack contents or a host address."""
    from angr.analyses.decompiler.structured_codegen.c import CTypeCast

    from inertia.lowering.gp_register_state import runtime_gp_expression_view_8616, runtime_gp_state_expr_8616

    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    state = runtime_gp_state_expr_8616(base, codegen=codegen, function_addr=REACH_FUNC_ADDR)
    write = CAssignment(state, CConstant(4, SimTypeLong(False), codegen=codegen), codegen=codegen)
    codegen.cfunc.statements = CStatements([write], codegen=codegen)
    data = bytes.fromhex(encoding)
    compare = REACH_FUNC_ADDR + len(data)
    _install_reach_inventory(monkeypatch, project, codegen, (
        (REACH_FUNC_ADDR, (), data + bytes.fromhex("3bc77402")),
    ))
    fact = ConditionIR("eq", IRValue(MemSpace.REG, name="ax", size=2), IRValue(MemSpace.REG, name="di", size=2),
                       producer_insn=compare, src_insn=compare + 2, block_addr=REACH_FUNC_ADDR)
    result = materialize_reaching_register_projection_8616(fact.lhs, fact, project, codegen)
    if expected is None:
        assert result.expression is None
        return
    assert result.stats.materialized_count == 1 and not result.stats.failure_count
    offset = result.expression
    assert isinstance(offset, CTypeCast) and isinstance(offset.dst_type, SimTypeShort)
    assert offset.dst_type.signed is False
    assert isinstance(offset.expr, CBinaryOp) and offset.expr.op == "Add"
    assert isinstance(offset.expr.lhs, CConstant) and offset.expr.lhs.value == expected
    view = runtime_gp_expression_view_8616(offset.expr.rhs)
    assert view is not None and view.register_name == base[1:]

@pytest.mark.parametrize("damage", [
    "none", "clobber", "changed", "collision", "bypass", "missing_tag", "other_lane", "address", "late", "group",
    "signed", "self", "redefined",
])
def test_captured_word_guard_requires_reaching_publication(monkeypatch, damage):
    """A snapshot must be the exact published word and still dominate its use."""
    from angr.analyses.decompiler.structured_codegen.c import CIfElse, CUnaryOp

    from inertia.lowering.gp_register_state import _runtime_gp_subview_write_8616, runtime_gp_state_expr_8616
    from inertia.lowering.gp_register_versions import _CAPTURE_TAG
    from inertia.semantics import callsite_register_provenance as provenance
    from inertia.structuring.condition_lowering import build_same_block_register_assignment_index_8616
    from inertia.structuring.condition_register_storage import materialized_register_storage_8616

    project = SimpleNamespace(arch=Arch86_16())
    codegen = _reach_codegen(project)
    entry, compare = REACH_FUNC_ADDR, 0x3200
    di = runtime_gp_state_expr_8616("edi", codegen=codegen, function_addr=entry)
    word = SimTypeShort(damage == "signed").with_arch(project.arch)
    tmp = CVariable(SimTemporaryVariable(7, 2), variable_type=word, codegen=codegen)
    other = CVariable(SimTemporaryVariable(7, 2), variable_type=word, codegen=codegen)
    tags = {"ins_addr": entry, "vex_block_addr": entry}
    literal = CConstant(9, word, codegen=codegen)
    capture = CAssignment(tmp, tmp if damage == "self" else literal, codegen=codegen,
                          tags={**tags, _CAPTURE_TAG: damage != "missing_tag"})
    publication = _runtime_gp_subview_write_8616(
        "esi" if damage == "other_lane" else "edi", 0, 2, di, other if damage == "collision" else tmp,
        entry, tags=tags,
    )
    body = CStatements([], codegen=codegen)
    guard = CIfElse([(tmp, body)], codegen=codegen, tags={"ins_addr": compare + 2})
    stmts = [capture, publication]
    if damage == "redefined":
        stmts.append(CAssignment(di, literal, codegen=codegen,
                                 tags={"ins_addr": entry + 6, "vex_block_addr": entry + 6}))
    if damage == "changed":
        stmts.append(CAssignment(tmp, literal, codegen=codegen))
    if damage == "address":
        stmts.append(CAssignment(di, CUnaryOp("Reference", tmp, codegen=codegen), codegen=codegen))
    if damage == "bypass":
        stmts = [CIfElse([(literal, CStatements(stmts, codegen=codegen))], codegen=codegen)]
    if damage == "group":
        stmts = [CStatements(stmts, codegen=codegen)]
    stmts.insert(0 if damage == "late" else len(stmts), guard)
    codegen.cfunc.statements = CStatements(stmts, codegen=codegen)
    _install_reach_inventory(monkeypatch, project, codegen, (
        (entry, (), bytes.fromhex("bf0900e85000")),
        (entry + 6, (entry,), bytes.fromhex("bf0400" if damage == "redefined" else "90")),
        (compare, (entry + 6,), bytes.fromhex("3bc77402")),
    ))
    monkeypatch.setattr(provenance, "_call_instruction_preserves_register_8616",
                        lambda *args: damage != "clobber")
    condition = ConditionIR("eq", IRValue(MemSpace.REG, name="ax", size=2),
                            IRValue(MemSpace.REG, name="di", size=2), width_bits=16,
                            producer_insn=compare, src_insn=compare + 2, block_addr=compare)
    expression = materialized_register_storage_8616(
        build_same_block_register_assignment_index_8616(codegen), "di", project.arch.registers["di"][0], 2,
        condition, compare, project, codegen,
    )
    assert (expression is tmp) == (damage in {"none", "group"})
    if damage == "clobber":
        assert expression is None
