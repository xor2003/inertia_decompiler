"""Rebind exact outgoing store lvalues without moving shared stack reads."""

from copy import copy
from dataclasses import replace
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import SimTypeChar, SimTypeShort
from angr.sim_variable import SimStackVariable

from inertia.alias.segment_stack_restore import build_x86_16_stack_register_restore_artifact_8616
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.ir.analysis.stack_frame_ir import build_x86_16_ir_frame_access_artifact
from inertia.lowering.gp_register_state import runtime_gp_state_expr_8616
from inertia.lowering.stack_storage_evidence import proven_bp_entry_sp_delta_8616
from inertia.lowering.stack_variable_coordinates import (
    record_stack_variable_coordinate_projection_8616,
    stack_variable_coordinate_registry_8616,
)
from tests.alias.test_x86_16_segment_stack_restore import _lift_function
from tests.lowering.test_x86_16_gp_stack_restore import _Codegen

pytestmark = pytest.mark.decompiler


@pytest.fixture(scope="module")
def native_save_evidence():
    # The BP-relative load gives the independent frame analyzer a live access.
    ir = _lift_function(bytes.fromhex("55 89e5 57 56 8a4604 5e 5f 5d c3"))
    frame = build_x86_16_ir_frame_access_artifact(ir)
    restores = build_x86_16_stack_register_restore_artifact_8616(ir, tracked_registers=frozenset({"di", "si"}))
    return ir, frame, restores


def _aliased_gp_save_codegen(native_save_evidence, *, unresolved_read=False):
    ir, frame, restores = native_save_evidence
    head = ir.function_addr
    codegen = _Codegen(project=SimpleNamespace(arch=Arch86_16()))
    byte = SimTypeChar(False)
    shared = tuple(c.CVariable(
        SimStackVariable(offset, 1, base="bp", region=head), variable_type=byte, codegen=codegen,
    ) for offset in (-2, -1))
    stores = []
    for site, reg in ((0x1000, "bp"), (0x1003, "di"), (0x1004, "si")):
        word = runtime_gp_state_expr_8616(reg, codegen=codegen, function_addr=head)
        high = c.CBinaryOp("Shr", word, c.CConstant(8, byte, codegen=codegen), codegen=codegen)
        rows = [op for block in ir.blocks for op in block.instrs if op.op == "STORE" and op.addr == site]
        for row, lhs, rhs in zip(rows, shared, (word, high), strict=True):
            assert row.origin is not None
            stores.append(c.CAssignment(lhs, rhs, codegen=codegen, tags={
                "vex_block_addr": row.origin.block_addr, "vex_stmt_idx": row.origin.statement_index,
                "ins_addr": site,
            }))
    read = c.CReturn(shared[0], codegen=codegen)
    statements = [*stores, read] if unresolved_read else stores
    codegen.cfunc = SimpleNamespace(
        addr=head, statements=c.CStatements(statements, codegen=codegen),
        unified_local_vars={local.variable: {(local, local.type)} for local in shared},
        variables_in_use={local.variable: local for local in shared},
    )
    codegen._inertia_vex_ir_artifact = ir
    codegen._inertia_vex_ir_frame = frame
    codegen._inertia_stack_register_restore_artifact_8616 = restores
    codegen._inertia_callsite_summary_inventory_8616 = {}
    assert proven_bp_entry_sp_delta_8616(codegen) == -2
    return codegen, stores, shared, read


@pytest.mark.parametrize("unresolved_read", [False, True])
def test_lowering_separates_aliased_bp_di_si_save_bytes(native_save_evidence, unresolved_read):
    from inertia.lowering.outgoing_stack_store_coordinates import lower_outgoing_stores_8616

    codegen, stores, shared, read = _aliased_gp_save_codegen(native_save_evidence, unresolved_read=unresolved_read)
    original_values = [store.rhs for store in stores]

    changed = lower_outgoing_stores_8616(codegen)

    assert [store.rhs for store in stores] == original_values
    assert tuple(store.lhs for store in stores[:2]) == shared
    if unresolved_read:
        assert not changed
        assert tuple(store.lhs for store in stores) == shared * 3
        assert read.retval is shared[0]
        assert not stack_variable_coordinate_registry_8616(codegen).projections
        return

    assert changed
    rebound = tuple(store.lhs for store in stores[2:])
    assert tuple(local.variable.offset for local in rebound) == (-4, -3, -6, -5)
    registry = stack_variable_coordinate_registry_8616(codegen)
    assert tuple(registry.for_variable(local.variable).bp_offset for local in rebound) == (-2, -1, -4, -3)
    assert not lower_outgoing_stores_8616(codegen)
    assert tuple(store.lhs for store in stores[2:]) == rebound


def test_dce_keeps_native_byte_saves_required_for_gp_restore_proof(native_save_evidence):
    from inertia.cli.cli_c_ast_rewrites import _prune_dead_local_assignments
    from inertia.lowering.gp_stack_restore import materialize_gp_stack_restores_8616
    from inertia.lowering.outgoing_stack_store_coordinates import lower_outgoing_stores_8616
    from inertia.postprocess.optimization.dce import _dead_code_elimination_8616

    codegen, stores, _shared, _read = _aliased_gp_save_codegen(native_save_evidence)
    assert lower_outgoing_stores_8616(codegen)
    assert not materialize_gp_stack_restores_8616(codegen)
    assert codegen._inertia_gp_stack_restore_lowering_stats_8616.materialized_count == 2
    codegen._inertia_callsite_materialization_stats = SimpleNamespace(
        call_target_fact_count=0, call_target_materialized_count=0,
        call_arg_fact_count=0, call_arg_materialized_count=0,
    )
    root = copy(codegen.cfunc.statements)
    root.statements = [copy(statement) for statement in root.statements]
    codegen.cfunc.statements = codegen.cfunc.body = root
    retained = tuple(root.statements[2:6])
    assert all(clone is not original for clone, original in zip(retained, stores[2:], strict=True))
    typ = SimTypeChar(False)
    local = c.CVariable(SimStackVariable(-0x20, 1, base="bp", region=codegen.cfunc.addr),
                        variable_type=typ, codegen=codegen)
    dead = c.CAssignment(local, c.CConstant(7, typ, codegen=codegen), codegen=codegen)
    root.statements.append(dead)

    assert _dead_code_elimination_8616(codegen)

    statements = codegen.cfunc.statements.statements
    assert dead not in statements
    assert tuple(store for store in retained if store in statements) == retained
    assert not materialize_gp_stack_restores_8616(codegen)
    assert codegen._inertia_gp_stack_restore_lowering_stats_8616.materialized_count == 2

    # CLI cleanup runs again after the postprocess DCE passes.
    statements.append(dead)
    assert _prune_dead_local_assignments(codegen)
    statements = codegen.cfunc.statements.statements
    assert dead not in statements
    assert tuple(store for store in retained if store in statements) == retained

    statements.remove(retained[-1])
    assert not materialize_gp_stack_restores_8616(codegen)
    assert codegen._inertia_gp_stack_restore_lowering_stats_8616.materialized_count == 1
    assert {pair[2] for pair in codegen._inertia_gp_stack_restore_materialized_pairs_8616} == {"di"}


@pytest.fixture
def outgoing_store():
    from inertia.alias.outgoing_stack_stores import OutgoingStackStore8616
    from inertia.lowering.outgoing_stack_store_coordinates import rebind_outgoing_stores_8616

    fact = OutgoingStackStore8616(
        function_addr=0x1000,
        block_addr=0x1010,
        statement_index=3,
        instruction_addr=0x1014,
        entry_sp_offset=-28,
        bp_offset=-26,
    )
    codegen = _Codegen(project=SimpleNamespace(arch=Arch86_16()))
    variable = SimStackVariable(-8, 1, base="bp", name="local_8", region=fact.function_addr)
    local = c.CVariable(variable, variable_type=SimTypeChar(False), codegen=codegen)
    value = c.CConstant(0x2A, SimTypeChar(False), codegen=codegen)
    store = c.CAssignment(
        local,
        value,
        codegen=codegen,
        tags={
            "ins_addr": fact.instruction_addr,
            "vex_block_addr": fact.block_addr,
            "vex_stmt_idx": fact.statement_index,
        },
    )
    read = c.CReturn(local, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        addr=fact.function_addr,
        statements=c.CStatements([store, read], codegen=codegen),
        unified_local_vars={variable: {(local, local.type)}},
        variables_in_use={variable: local},
    )
    return rebind_outgoing_stores_8616, codegen, fact, store, read


def test_rebinds_only_the_exact_store_lvalue(outgoing_store):
    rebind, codegen, fact, store, read = outgoing_store
    original_local = read.retval
    original_value = store.rhs
    original_tags = dict(store.tags)

    assert rebind(codegen, (fact,))
    stats = codegen._inertia_outgoing_store_stats_8616
    assert (stats.raw_fact_count, stats.normalized_fact_count, stats.classified_fact_count) == (1, 1, 1)
    assert (stats.materialized_count, stats.failure_count) == (1, 0)

    assert codegen.cfunc.statements.statements == [store, read]
    assert read.retval is original_local
    assert original_local.variable.offset == -8
    assert store.rhs is original_value
    assert store.tags == original_tags
    rebound = store.lhs
    assert rebound is not original_local
    assert rebound.variable is not original_local.variable
    assert rebound.type == original_local.type
    assert rebound.variable.offset == -28
    assert rebound.variable.base == "bp"
    assert rebound.variable.size == 1
    assert rebound.variable.region == codegen.cfunc.addr
    registry = stack_variable_coordinate_registry_8616(codegen)
    assert registry is not None
    projection = registry.for_variable(rebound.variable)
    assert projection is not None
    assert (projection.bp_offset, projection.entry_sp_offset, projection.size) == (-26, -28, 1)
    assert original_local.variable in codegen.cfunc.unified_local_vars
    assert rebound.variable in codegen.cfunc.unified_local_vars
    assert codegen.cfunc.variables_in_use[original_local.variable] is original_local
    assert codegen.cfunc.variables_in_use[rebound.variable] is rebound

    assert not rebind(codegen, (fact,))
    assert store.lhs is rebound


@pytest.mark.parametrize("stale_field", [
    "function_addr", "block_addr", "statement_index", "instruction_addr", None,
], ids=["function", "block", "statement", "instruction", "duplicate"])
def test_refuses_nonunique_or_stale_outgoing_store_evidence(outgoing_store, stale_field):
    rebind, codegen, fact, store, read = outgoing_store
    local = store.lhs
    value = store.rhs
    declarations = dict(codegen.cfunc.unified_local_vars)
    uses = dict(codegen.cfunc.variables_in_use)
    if stale_field is None:
        facts = (fact, fact)
    else:
        facts = (replace(fact, **{stale_field: getattr(fact, stale_field) + 1}),)

    assert not rebind(codegen, facts)

    assert codegen.cfunc.statements.statements == [store, read]
    assert store.lhs is local
    assert local.variable.offset == -8
    assert read.retval is local
    assert store.rhs is value
    assert codegen.cfunc.unified_local_vars == declarations
    assert codegen.cfunc.variables_in_use == uses


def test_refuses_a_word_typed_lvalue_for_one_store_byte(outgoing_store):
    rebind, codegen, fact, store, read = outgoing_store
    local = store.lhs
    local.variable_type = SimTypeShort(False)
    codegen.cfunc.unified_local_vars[local.variable] = {(local, local.type)}
    declarations = dict(codegen.cfunc.unified_local_vars)
    uses = dict(codegen.cfunc.variables_in_use)

    assert not rebind(codegen, (fact,))

    assert store.lhs is local
    assert read.retval is local
    assert codegen.cfunc.unified_local_vars == declarations
    assert codegen.cfunc.variables_in_use == uses


def test_refuses_target_projection_with_a_different_raw_offset(outgoing_store):
    rebind, codegen, fact, store, read = outgoing_store
    original_local = store.lhs
    variable = SimStackVariable(
        -30, 1, base="bp", name="outgoing_1a", region=fact.function_addr,
    )
    target = c.CVariable(variable, variable_type=SimTypeChar(False), codegen=codegen)
    codegen.cfunc.unified_local_vars[variable] = {(target, target.type)}
    codegen.cfunc.variables_in_use[variable] = target
    projection = record_stack_variable_coordinate_projection_8616(
        codegen, variable=variable, cvar=target, bp_offset=-26, entry_sp_offset=-28, size=1,
    )
    declarations = dict(codegen.cfunc.unified_local_vars)
    uses = dict(codegen.cfunc.variables_in_use)

    assert not rebind(codegen, (fact,))

    assert store.lhs is original_local
    assert read.retval is original_local
    assert target.variable.offset == -30
    registry = stack_variable_coordinate_registry_8616(codegen)
    assert registry.projections == (projection,)
    assert registry.for_variable(variable) is projection
    assert codegen.cfunc.unified_local_vars == declarations
    assert codegen.cfunc.variables_in_use == uses
