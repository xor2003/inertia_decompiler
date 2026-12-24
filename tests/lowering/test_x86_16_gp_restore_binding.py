"""GP restore consumers must prove both instruction scope and byte identity."""

from dataclasses import replace
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen import c as c
from angr.sim_type import SimTypeChar, SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.ir import IRBlock, IRCallStackEffect8616, IRFunctionArtifact, IRInstr
from inertia.lowering.gp_adjusted_restore import adjusted_restore
from inertia.lowering.gp_register_state import (
    runtime_gp_state_assignment_8616,
    runtime_gp_state_expr_8616,
)
from inertia.lowering.gp_stack_restore import materialize_gp_stack_restores_8616
from inertia.pipeline.errors import PipelineHardError
from tests.lowering.test_x86_16_gp_stack_restore import _artifact, _assignment, _Codegen


def _restore(codegen, offset, address, register="ax"):
    byte = SimTypeChar(False)
    low = c.CVariable(SimStackVariable(offset, 1, base="bp"), variable_type=byte, codegen=codegen)
    high = c.CVariable(SimStackVariable(offset + 1, 1, base="bp"), variable_type=byte, codegen=codegen)
    joined = c.CBinaryOp("Or", low, c.CBinaryOp(
        "Shl", high, c.CConstant(8, byte, codegen=codegen), codegen=codegen,
    ), codegen=codegen)
    reg_offset, reg_size = codegen.project.arch.registers[register]
    target = c.CVariable(SimRegisterVariable(reg_offset, reg_size, name=register),
                        variable_type=SimTypeShort(False), codegen=codegen)
    return c.CAssignment(target, joined, codegen=codegen, tags={"ins_addr": address})


def _codegen():
    codegen = _Codegen(project=SimpleNamespace(arch=Arch86_16()))
    codegen.cfunc = SimpleNamespace(addr=0x1000, statements=None,
                                   unified_local_vars={}, variables_in_use={})
    codegen._inertia_stack_register_restore_artifact_8616 = _artifact()
    return codegen


def test_restore_refuses_other_stack_bytes_despite_matching_instruction():
    codegen = _codegen()
    restore = _restore(codegen, -4, 0x1008)
    original = restore.rhs
    marker = _assignment(codegen, restore.lhs, 0x1001)
    codegen.cfunc.statements = c.CStatements([marker, restore], codegen=codegen)

    with pytest.raises(PipelineHardError, match="none materialized"):
        materialize_gp_stack_restores_8616(codegen)
    assert restore.rhs is original


def test_compound_container_does_not_transfer_restore_ownership_to_siblings():
    codegen = _codegen()
    restore = _restore(codegen, -2, 0x1008)
    unrelated = _restore(codegen, -2, 0x1009, "bx")
    original = unrelated.rhs
    marker = _assignment(codegen, restore.lhs, 0x1001)
    nested = c.CStatements([restore, unrelated], codegen=codegen)
    codegen.cfunc.statements = c.CStatements([marker, nested], codegen=codegen)

    assert materialize_gp_stack_restores_8616(codegen)
    assert isinstance(restore.rhs, c.CVariable)
    assert unrelated.rhs is original


def test_cross_register_restore_replay_does_not_duplicate_snapshot():
    """PUSH AX followed by POP BX has one durable save/restore identity."""
    codegen = _codegen()
    artifact = _artifact()
    fact = replace(artifact.facts[0], restore_register="bx")
    codegen._inertia_stack_register_restore_artifact_8616 = replace(artifact, facts=(fact,))
    restore = _restore(codegen, -2, fact.restore_instruction_addr, "bx")
    marker = _assignment(codegen, restore.lhs, fact.saved_instruction_addr + 1)
    codegen.cfunc.statements = c.CStatements([marker, restore], codegen=codegen)

    assert materialize_gp_stack_restores_8616(codegen)
    statements = tuple(codegen.cfunc.statements.statements)
    for _ in range(3):
        assert not materialize_gp_stack_restores_8616(codegen)
        assert tuple(codegen.cfunc.statements.statements) == statements
    stats = codegen._inertia_gp_stack_restore_lowering_stats_8616
    assert stats.materialized_count == 1
    assert stats.failure_count == 0
    assert stats.closed


@pytest.mark.parametrize("corruption", [None, "value", "order", "overwrite", "goto", "clone", "branch", "reader"])
@pytest.mark.parametrize("nested", [False, True])
def test_existing_byte_saves_need_no_duplicate_wide_snapshot(corruption, nested):
    """Existing byte storage counts only with matching values and dominance."""
    codegen = _codegen()
    fact = _artifact().facts[0]
    restore = _restore(codegen, -2, fact.restore_instruction_addr)
    low, high = restore.rhs.lhs, restore.rhs.rhs.lhs
    source = runtime_gp_state_expr_8616("ax", codegen=codegen, function_addr=0x1000)
    low_save = c.CAssignment(low, source, codegen=codegen,
                            tags={"ins_addr": fact.saved_instruction_addr})
    high_value = c.CBinaryOp("Shr", source, c.CConstant(8, SimTypeChar(False), codegen=codegen),
                            codegen=codegen)
    high_save = c.CAssignment(high, high_value, codegen=codegen,
                             tags={"ins_addr": fact.saved_instruction_addr})
    restore = runtime_gp_state_assignment_8616("ax", restore.rhs, codegen=codegen,
                                               function_addr=0x1000)
    assert restore is not None
    restore.tags = {"ins_addr": fact.restore_instruction_addr}
    marker = _assignment(codegen, _restore(codegen, -8, 0x1001).lhs, 0x1001)
    statements = [low_save, high_save, marker, restore]
    if corruption == "value":
        high_save.rhs = low_save.rhs
    elif corruption == "order":
        statements = [marker, restore, low_save, high_save]
    elif corruption == "overwrite":
        statements.insert(2, _assignment(codegen, low, 0x1001))
    elif corruption == "goto":
        statements.insert(0, c.CGoto(fact.restore_instruction_addr, None, codegen=codegen))
    elif corruption == "clone":
        statements.append(_restore(codegen, -8, fact.restore_instruction_addr))
    elif corruption == "branch":
        body = c.CStatements([low_save, high_save], codegen=codegen)
        condition = c.CConstant(1, SimTypeChar(False), codegen=codegen)
        statements = [c.CIfElse([(condition, body)], codegen=codegen), marker, restore]
    elif corruption == "reader":
        marker.rhs = low
    if nested:
        statements = [c.CStatements(statements[:2], codegen=codegen),
                      c.CStatements(statements[2:], codegen=codegen)]
    codegen.cfunc.statements = c.CStatements(statements, codegen=codegen)
    before = tuple(statements)

    changed = materialize_gp_stack_restores_8616(codegen)

    if corruption in (None, "reader"):
        assert not changed
        assert tuple(codegen.cfunc.statements.statements) == before
        assert not codegen._inertia_gp_stack_restore_snapshots_8616
        assert not materialize_gp_stack_restores_8616(codegen)
    else:
        assert changed
    assert codegen._inertia_gp_stack_restore_lowering_stats_8616.materialized_count == 1

@pytest.mark.parametrize("mutation", ["none", "foreign", "high", "delta", "incomplete", "duplicate", "native", "unknown", "branch"])
def test_sp_adjustment_needs_matching_byte_views(mutation):
    """No unrelated instruction or unbound CALL may authorize an adjusted reload."""
    cg = _codegen()
    fact = replace(_artifact().facts[0], block_addr=0x1010, saved_instruction_addr=0x1010,
                   restore_instruction_addr=0x1018, stack_offsets=(-4, -3))
    effect = IRCallStackEffect8616(net_stack_delta=-4 if mutation == "delta" else -2,
                                   complete=mutation != "unknown")
    call = IRInstr("CALL", None, (), addr=0x100D, call_stack_effect=effect)
    ir = IRFunctionArtifact(function_addr=0x1000, blocks=(
        IRBlock(addr=0x1000, instrs=(call,), successor_addrs=(0x1010,)),
        IRBlock(addr=0x1010),
    ))
    cg._inertia_vex_ir_artifact = replace(ir) if mutation == "foreign" else ir
    cg._inertia_stack_register_restore_artifact_8616 = replace(_artifact(), facts=(fact,), source_artifact=ir)
    native = _restore(cg, -2, 0x1018)
    source = runtime_gp_state_expr_8616("ax", codegen=cg, function_addr=0x1000)
    upper = c.CBinaryOp("Shr", source, c.CConstant(8, SimTypeChar(False), codegen=cg), codegen=cg)
    low = c.CAssignment(native.rhs.lhs, source, tags={"ins_addr": 0x1010}, codegen=cg)
    high = c.CAssignment(native.rhs.rhs.lhs, source if mutation == "high" else upper,
                         tags={"ins_addr": 0x1010}, codegen=cg)
    restore = runtime_gp_state_assignment_8616("ax", native.rhs, codegen=cg, function_addr=0x1000)
    assert restore is not None
    restore.tags = {"ins_addr": 0x1018}
    body = [low, high, native if mutation == "native" else restore]
    if mutation == "branch":
        body.insert(2, c.CReturn([], codegen=cg))
    if mutation == "duplicate":
        body.append(restore)
    if mutation == "incomplete":
        body.pop(0)
    tree = c.CStatements(body, codegen=cg)
    pair = adjusted_restore(cg, fact, (tree,), 0x1000)
    assert (pair is not None) == (mutation == "none")


@pytest.mark.parametrize("shift", [8, 7])
def test_adjusted_word_save_survives_unrelated_local_overwrite(shift):
    """An alias-proven register snapshot stays separate from the reused C local."""
    from angr.sim_type import SimTypeNum, SimTypePointer

    from inertia.lowering.gp_stack_restore_identity import _runtime_restore_word_8616
    from tests.lowering.test_x86_16_gp_restore_word_views import _fixture

    cg, terminal = _fixture(value=None, shift=shift)
    fact = replace(_artifact().facts[0], block_addr=0x1010, saved_instruction_addr=0x1010,
                   restore_instruction_addr=0x1018, stack_offsets=(-4, -3))
    effect = IRCallStackEffect8616(net_stack_delta=-2, complete=True)
    call = IRInstr("CALL", None, (), addr=0x100D, call_stack_effect=effect)
    ir = IRFunctionArtifact(function_addr=0x1000, blocks=(
        IRBlock(addr=0x1000, instrs=(call,), successor_addrs=(0x1010,)),
        IRBlock(addr=0x1010),
    ))
    cg._inertia_vex_ir_artifact = ir
    cg._inertia_stack_register_restore_artifact_8616 = replace(_artifact(), facts=(fact,), source_artifact=ir)
    word = terminal.retval
    local = word.lhs.expr
    word.rhs = c.CTypeCast(None, SimTypeNum(16, False), word.rhs, codegen=cg)
    pointer = c.CTypeCast(None, SimTypePointer(SimTypeChar(False)).with_arch(cg.project.arch),
                         c.CUnaryOp("Reference", local, codegen=cg), codegen=cg)
    source = runtime_gp_state_expr_8616("ax", codegen=cg, function_addr=0x1000)
    high = c.CBinaryOp("Shr", source, c.CConstant(8, SimTypeShort(False), codegen=cg), codegen=cg)
    saves = [
        c.CAssignment(c.CIndexedVariable(pointer, c.CConstant(i, SimTypeShort(False), codegen=cg),
                                        codegen=cg), value, tags={"ins_addr": 0x1010}, codegen=cg)
        for i, value in enumerate((source, high))
    ]
    overwrite = _assignment(cg, local, 0x1013)
    pop = runtime_gp_state_assignment_8616("ax", word, codegen=cg, function_addr=0x1000)
    assert pop is not None
    pop.tags = {"ins_addr": 0x1018}
    tree = c.CStatements([*saves, overwrite, pop], codegen=cg)
    cg.cfunc.statements = tree
    before = list(tree.statements)
    if shift != 8:
        with pytest.raises(PipelineHardError, match="none materialized"):
            materialize_gp_stack_restores_8616(cg)
        assert tree.statements == before
        return
    assert materialize_gp_stack_restores_8616(cg)
    snapshot, retained, reload = tree.statements
    assert retained is overwrite
    assert snapshot.lhs.variable.offset == -4
    assert snapshot.lhs.variable != local.variable
    restored = _runtime_restore_word_8616(reload, "ax")
    assert isinstance(restored, c.CVariable) and restored.variable == snapshot.lhs.variable
    assert not materialize_gp_stack_restores_8616(cg)
    assert tree.statements == [snapshot, overwrite, reload]


def _add_save_pair(mutation, cg, body):
    """Exercise independently bound native and generated stack ranges."""
    if mutation in ("pair", "wrong_high", "consumer", "other_local", "projected"):
        native = _restore(cg, -2, 0x1020)
        source = runtime_gp_state_expr_8616("si", codegen=cg, function_addr=0x1000)
        upper = c.CBinaryOp("Shr", source, c.CConstant(8, SimTypeChar(False), codegen=cg), codegen=cg)
        low = c.CAssignment(native.rhs.lhs, source, tags={"ins_addr": 0x1010}, codegen=cg)
        high = c.CAssignment(native.rhs.rhs.lhs, source if mutation == "wrong_high" else upper,
                             tags={"ins_addr": 0x1010}, codegen=cg)
        body[:0] = [low, high]
        if mutation == "other_local":
            body[-1] = c.CReturn(_restore(cg, -4, 0x1020).rhs, codegen=cg)
        if mutation in ("consumer", "projected"):
            body[-1] = c.CReturn(low.lhs, codegen=cg)


def _projection_fixture(mutation, cg, expression):
    """Build tagged generated projections and adversarial lookalikes."""
    if mutation in ("segment", "pointer", "fake", "mismatch", "nested", "arity"):
        pointer = mutation == "pointer"
        tag = "inertia_x86_16_runtime_pointer_helper" if pointer else "inertia_x86_16_runtime_segment_helper"
        target = "PTR_U16" if pointer else "SEG_U8"
        args = [expression] if pointer or mutation == "arity" else [expression, expression]
        if mutation == "nested":
            args[0] = c.CFunctionCall("unknown", None, [], codegen=cg)
        tags = {} if mutation == "fake" else {tag: "SEG_U16" if mutation == "mismatch" else target}
        expression = c.CFunctionCall(target, None, args, codegen=cg, tags=tags)
    if mutation in ("insert", "untagged", "wide"):
        tags = {"inertia_x86_16_insert_base_bits": 16, "inertia_x86_16_insert_value_bits": 32 if mutation == "wide" else 8}
        expression = c.CFunctionCall("_INSERT", None, [expression] * 3, codegen=cg,
                                     tags={} if mutation == "untagged" else tags)
    return expression


@pytest.mark.parametrize("mutation", [
    "none", "native_write", "foreign", "call", "exit", "c_call", "stack_read", "register", "empty", "disjoint", "overlap", "pair", "wrong_high", "consumer",
    "segment", "pointer", "fake", "mismatch", "nested", "arity",
    "pointer_arg", "pointer_local",
    "insert", "untagged", "wide", "other_local", "projected",
])
def test_prove_untouched_restore_only_from_current_complete_body(mutation):
    """Missing C nodes alone never prove a deleted save/restore pair."""
    from inertia.ir import IRValue, MemSpace
    from inertia.lowering.gp_unchanged_restore import unchanged_restore

    cg = _codegen()
    reg = IRValue(MemSpace.REG, name="si", size=2)
    fact = replace(_artifact().facts[0], block_addr=0x1020, saved_instruction_addr=0x1010,
                   saved_register="si", restore_register="si", restore_instruction_addr=0x1020)
    if mutation in ("other_local", "projected"):
        fact = replace(fact, stack_offsets=(-6, -5))
    save = IRInstr("MOV", None, (reg,), addr=0x1010)
    pop = IRInstr("MOV", reg, (), addr=0x1020)
    ops = [save]
    if mutation == "call":
        ops.append(IRInstr("CALL", None, (), addr=0x1011))
    if mutation == "native_write":
        ops.append(IRInstr("MOV", reg, (), addr=0x1011))
    ir = IRFunctionArtifact(function_addr=0x1000, blocks=(
        IRBlock(addr=0x1000, successor_addrs=(0x1010,)),
        IRBlock(addr=0x1010, instrs=tuple(ops), successor_addrs=() if mutation == "exit" else (0x1020,)),
        IRBlock(addr=0x1020, instrs=(pop,)),
    ))
    cg._inertia_vex_ir_artifact = replace(ir) if mutation == "foreign" else ir
    cg._inertia_stack_register_restore_artifact_8616 = replace(_artifact(), facts=(fact,), source_artifact=ir)
    expression = c.CConstant(0, SimTypeShort(False), codegen=cg)
    if mutation == "stack_read":
        expression = _restore(cg, -2, 0x1020).rhs
    if mutation == "register":
        expression = runtime_gp_state_expr_8616("si", codegen=cg, function_addr=0x1000)
    if mutation in ("disjoint", "overlap"):
        from angr.sim_variable import SimRegisterVariable

        offset = cg.project.arch.registers["si"][0]
        variable = SimRegisterVariable(offset + (2 if mutation == "disjoint" else 1), 2)
        expression = c.CVariable(variable, variable_type=SimTypeShort(False), codegen=cg)
    if mutation == "c_call":
        expression = c.CFunctionCall("other", None, [], codegen=cg)
    if mutation in ("pointer_arg", "pointer_local"):
        from angr.sim_type import SimTypePointer

        slot = SimStackVariable(2 if mutation == "pointer_arg" else -2, 2, base="bp")
        expression = c.CVariable(slot, variable_type=SimTypePointer(SimTypeChar()).with_arch(cg.project.arch), codegen=cg)
    expression = _projection_fixture(mutation, cg, expression)
    body: list[c.CStatement] = [] if mutation == "empty" else [c.CReturn(expression, codegen=cg)]
    _add_save_pair(mutation, cg, body)
    tree = c.CStatements(body, codegen=cg)
    assert unchanged_restore(cg, (tree,), fact, 0x1000) == (mutation in ("none", "disjoint", "pair", "pointer", "segment", "pointer_arg", "insert", "other_local"))


def _exit_value(codegen, literal, void_return, local_offset=None):
    """Construct a direct exit value without consuming a register."""
    if void_return:
        return None
    if local_offset is None:
        return c.CConstant(literal, SimTypeShort(False), codegen=codegen)
    return c.CVariable(
        SimStackVariable(local_offset, 2, base="bp"), variable_type=SimTypeShort(False), codegen=codegen,
    )


@pytest.mark.parametrize(("fault", "void_return", "local_offset"), [
    pytest.param(None, False, None, id="constants"),
    pytest.param(None, True, None, id="void"),
    pytest.param(None, False, -4, id="stack_local"),
    pytest.param("return_overlap", False, -2, id="return_overlap"),
    pytest.param("native_overlap", False, -6, id="native_overlap"),
    *(pytest.param(fault, False, None, id=fault) for fault in (
        "untagged_return", "overlapping_read", "post_restore_read", "indexed_load",
        "save_bypass", "return_value_tag", "shared_save", "coordinate_overlap", "register_return",
    )),
])
def test_materialize_si_snapshot_sharing_native_return(fault, void_return, local_offset):
    """Preserve one SI save and restore it along every proven C return path."""
    from inertia.ir import IRValue, MemSpace
    from inertia.lowering.gp_word_assignment import CGPWordAssignment8616
    from inertia.lowering.gp_word_runtime import GPRegisterRuntimeABI8616, select_gp_runtime_abi_8616

    codegen = _codegen()
    select_gp_runtime_abi_8616(codegen, GPRegisterRuntimeABI8616.COHERENT_WORD_VIEWS)
    si = IRValue(MemSpace.REG, name="si", size=2)
    fact = replace(
        _artifact().facts[0],
        saved_instruction_addr=0x1010,
        restore_instruction_addr=0x1020,
        block_addr=0x1020,
        saved_register="si",
        restore_register="si",
        stack_offsets=(-6, -5),
    )
    restore_instructions = [IRInstr("MOV", si, (), addr=0x1020)]
    from inertia.ir.core import AddressStatus, IRAddress, SegmentOrigin

    base = "si" if fault == "indexed_load" else "sp"
    address = IRAddress(MemSpace.SS, (base,), size=1, status=AddressStatus.STABLE,
                        segment_origin=SegmentOrigin.PROVEN, expr=("segmented_linear", "ss", base))
    restore_instructions.append(IRInstr("LOAD", None, (address,), addr=0x1021))
    if fault == "post_restore_read":
        restore_instructions.append(IRInstr("MOV", None, (si,), addr=0x1021))
    restore_instructions.append(IRInstr("RET", None, (), addr=0x1022))
    ir = IRFunctionArtifact(function_addr=0x1000, blocks=(
        IRBlock(addr=0x1000, successor_addrs=(0x1010, 0x101A) if fault == "save_bypass" else (0x1010,)),
        IRBlock(addr=0x1010, instrs=(IRInstr("MOV", None, (si,), addr=0x1010),),
                successor_addrs=(0x1015, 0x101A)),
        IRBlock(addr=0x1015, instrs=(IRInstr("CALL", None, (), addr=0x1015),),
                successor_addrs=(0x1020,)),
        IRBlock(addr=0x101A, successor_addrs=(0x1020,)),
        IRBlock(addr=0x1020, instrs=tuple(restore_instructions)),
    ))
    codegen._inertia_vex_ir_artifact = ir
    codegen._inertia_stack_register_restore_artifact_8616 = replace(
        _artifact(), facts=(fact,), source_artifact=ir,
    )

    return_tags = {"ins_addr": 0x1022}
    first_value = _exit_value(codegen, 7, void_return)
    first_return = c.CReturn(first_value, codegen=codegen, tags=return_tags)
    second_value = _exit_value(codegen, 9, void_return, local_offset)
    second_return_tags = return_tags
    if fault == "untagged_return":
        second_return_tags = {}
    elif fault == "return_value_tag":
        assert second_value is not None
        second_value.tags = return_tags
        second_return_tags = {"ins_addr": 0x101A}
    elif fault == "register_return":
        second_value = runtime_gp_state_expr_8616("si", codegen=codegen, function_addr=0x1000)
    second_return = c.CReturn(second_value, codegen=codegen, tags=second_return_tags)
    call = c.CFunctionCall("other", None, [], codegen=codegen, tags={"ins_addr": 0x1015})
    condition_offset = -6 if fault == "coordinate_overlap" else 2
    condition = c.CVariable(SimStackVariable(condition_offset, 2, base="bp"),
                            variable_type=SimTypeShort(False), codegen=codegen)
    if fault == "coordinate_overlap":
        from inertia.lowering.stack_variable_coordinates import record_stack_variable_coordinate_projection_8616

        record_stack_variable_coordinate_projection_8616(
            codegen, variable=condition.variable, cvar=condition, bp_offset=-6, entry_sp_offset=-8, size=2,
        )
    first_branch = c.CStatements([call, first_return], codegen=codegen)
    second_branch = c.CStatements([second_return], codegen=codegen)
    shared_write = _assignment(codegen, condition, 0x1016)
    first_branch.statements.insert(0, shared_write)
    second_branch.statements.insert(0, shared_write)
    selection = c.CIfElse([(condition, first_branch)], else_node=second_branch, codegen=codegen)
    statements = [selection]
    _add_save_pair("pair", codegen, statements)
    if fault == "shared_save":
        save_container = c.CStatements(statements[:2], codegen=codegen)
        statements[:2] = [save_container]
        first_branch.statements.insert(1, save_container)
    if fault == "overlapping_read":
        read = _assignment(codegen, c.CVariable(SimStackVariable(-12, 1, base="bp"),
                     variable_type=SimTypeChar(False), codegen=codegen), 0x1016)
        read.rhs = _restore(codegen, -2, 0x1020).rhs.lhs
        first_branch.statements.insert(1, read)
    codegen.cfunc.statements = root = c.CStatements(statements, codegen=codegen)

    if fault is not None:
        original_body = tuple(root.statements), tuple(first_branch.statements), tuple(second_branch.statements)
        with pytest.raises(PipelineHardError, match="classified but none materialized"):
            materialize_gp_stack_restores_8616(codegen)
        assert original_body == (tuple(root.statements), tuple(first_branch.statements), tuple(second_branch.statements))
        return

    assert materialize_gp_stack_restores_8616(codegen)
    expected_pair = (0x1010, 0x1020, "si")
    snapshots = [statement for statement in root.statements if statement.tags
                 and statement.tags.get("inertia_x86_16_gp_stack_save") == expected_pair]
    assert len(snapshots) == 1
    assert root.statements.index(snapshots[0]) < root.statements.index(selection)
    assert first_branch.statements[0] is second_branch.statements[0] is shared_write
    assert first_branch.statements[1] is call
    for branch, return_node in ((first_branch, first_return), (second_branch, second_return)):
        assert branch.statements[-1] is return_node
        assert isinstance(branch.statements[-2], CGPWordAssignment8616)
    assert first_return.retval is first_value
    assert second_return.retval is second_value
    assert not materialize_gp_stack_restores_8616(codegen)


def _spill_view(cg, word, fault):
    """Retain both read operands after structure projection."""
    from angr.sim_type import SimStruct

    local = word.lhs.expr
    if fault not in ("field", "field_offset", "field_ptr", "field_split", "unbound"):
        return local
    struct = SimStruct({"first": SimTypeShort(False), "next": SimTypeShort(False)}).with_arch(cg.project.arch)
    if fault == "unbound":
        struct = SimStruct({"first": SimTypeShort(False), "next": SimTypeShort(False)})
    assert isinstance(struct, SimStruct)
    base = c.CVariable(SimStackVariable(-2, 4, base="bp"), variable_type=struct, codegen=cg)
    member = c.CStructField(struct, 2 if fault == "field_offset" else 0, "first", codegen=cg)
    view = c.CVariableField(base, member, var_is_ptr=fault == "field_ptr", codegen=cg)
    word.lhs.expr = view
    if fault != "field_split":
        word.rhs.lhs.expr.lhs = view
    return view


@pytest.mark.parametrize("fault", ["none", "address", "other", "split", "overwrite", "shift", "untagged", "call", "register_write", "widened", "field", "field_offset", "field_ptr", "field_split", "unbound"])
def test_register_word_read_inside_expression(fault):
    """The exact saved SSA word can be consumed by an enclosing operation."""
    from angr.sim_type import SimTypePointer

    from tests.lowering.test_x86_16_gp_restore_word_views import _fixture

    cg, terminal = _fixture(value=None, shift=7 if fault == "shift" else 8)
    word = terminal.retval
    word.tags = {} if fault == "untagged" else {"ins_addr": 0x1008}
    if fault == "widened":
        word.lhs.expr.variable.size = 4
    local = _spill_view(cg, word, fault)
    pointer = c.CTypeCast(None, SimTypePointer(SimTypeChar(False)).with_arch(cg.project.arch),
                         c.CUnaryOp("Reference", local, codegen=cg), codegen=cg)
    short = SimTypeShort(False)
    reg = cg.project.arch.registers["bx" if fault == "other" else "ax"][0]
    source = c.CVariable(SimRegisterVariable(reg, 2), variable_type=short, codegen=cg)
    init = _assignment(cg, source, 0xffe)
    high = c.CBinaryOp("Shr", source, c.CConstant(8, short, codegen=cg), codegen=cg)
    saves = [
        c.CAssignment(c.CIndexedVariable(pointer, c.CConstant(i, short, codegen=cg), codegen=cg),
                      value, tags={"ins_addr": 0x1001 if fault == "address" else 0x1000}, codegen=cg)
        for i, value in enumerate((source, high))
    ]
    expr = c.CBinaryOp("And", word, c.CConstant(255, short, codegen=cg), codegen=cg)
    dest = c.CVariable(SimRegisterVariable(reg, 2, ident="out"), variable_type=short, codegen=cg)
    use = c.CAssignment(dest, expr, codegen=cg, tags={"ins_addr": 0x100a})
    body = [init, *saves, use]
    if fault == "register_write":
        update = runtime_gp_state_assignment_8616("cx", c.CConstant(1, short, codegen=cg), codegen=cg, function_addr=0x1000)
        assert update is not None
        body.insert(3, update)
    if fault == "split":
        body.insert(2, c.CReturn(None, codegen=cg))
    if fault == "overwrite":
        body.insert(3, _assignment(cg, local, 0x1006))
    if fault == "call":
        body.insert(3, c.CFunctionCall("unknown", None, [], codegen=cg))
    cg.cfunc.statements = c.CStatements(body, codegen=cg)
    from inertia.pipeline.errors import PipelineHardError

    if fault in ("none", "register_write", "widened", "field", "unbound"):
        assert not materialize_gp_stack_restores_8616(cg)
        assert cg._inertia_gp_stack_restore_lowering_stats_8616.materialized_count == 1
    else:
        with pytest.raises(PipelineHardError, match="GP stack-restore"):
            materialize_gp_stack_restores_8616(cg)


def _derived_projection(source):
    """Build the Semantics projection of one source IR with its own owners."""
    from inertia.ir.ssa_function import build_x86_16_function_ssa
    from inertia.semantics.call_outputs import materialize_call_outputs_8616
    from inertia.semantics.call_stack_effect_pipeline import CallSemanticProjection8616
    from inertia.semantics.call_stack_effects import materialize_call_stack_effects_8616

    effects = materialize_call_stack_effects_8616(source, {})
    outputs = materialize_call_outputs_8616(effects.function, {})
    return CallSemanticProjection8616(source, effects, outputs, build_x86_16_function_ssa(outputs.function))


def test_semantics_reattach_keeps_the_restore_proof_bound_to_the_attached_artifact():
    """The Semantics owner replaces a codegen's artifact with its materialized function.

    A restore proof the codegen already carries is proved again for the attached artifact, so the
    consumers that require exact lineage (`is_bound_to`) keep accepting it and prove the same
    facts. Without that step the proof would stay bound to the replaced artifact.
    """
    from inertia.alias.segment_stack_restore import apply_x86_16_stack_register_restore_artifact_8616
    from inertia.semantics.call_stack_effect_pipeline import _attach_semantic_artifacts_8616
    from tests.alias.test_x86_16_segment_stack_restore import _lift_function

    ir = _lift_function(bytes.fromhex("56 b8 00 00 5e c3"))  # push si; mov ax, 0; pop si; ret
    projection = _derived_projection(ir)
    assert projection.outputs.function is not ir

    stale = _codegen()
    stale._inertia_vex_ir_artifact = ir
    apply_x86_16_stack_register_restore_artifact_8616(None, stale)
    stale._inertia_vex_ir_artifact = projection.outputs.function  # the attachment without the owner's step
    assert not stale._inertia_stack_register_restore_artifact_8616.is_bound_to(stale._inertia_vex_ir_artifact)

    codegen = _codegen()
    codegen._inertia_vex_ir_artifact = ir
    apply_x86_16_stack_register_restore_artifact_8616(None, codegen)
    before = codegen._inertia_stack_register_restore_artifact_8616
    _attach_semantic_artifacts_8616(codegen, projection)

    after = codegen._inertia_stack_register_restore_artifact_8616
    assert codegen._inertia_vex_ir_artifact is projection.outputs.function
    assert after.is_bound_to(codegen._inertia_vex_ir_artifact)
    assert after is not before
    assert [(f.saved_instruction_addr, f.restore_instruction_addr, f.restore_register, f.stack_offsets)
            for f in after.facts] == [(f.saved_instruction_addr, f.restore_instruction_addr, f.restore_register,
                                      f.stack_offsets) for f in before.facts]
