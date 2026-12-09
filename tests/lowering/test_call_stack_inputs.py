"""Execute and independently validate real source-bound call SP contexts."""
import shutil
import subprocess
from dataclasses import replace
from itertools import count
from pathlib import Path
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen import c
from angr.knowledge_plugins.functions.function import Function
from angr.sim_type import SimTypeFunction, SimTypeInt, SimTypeNum, SimTypeShort

from inertia.lowering.call_stack_input_contracts import (
    CALL_STACK_INPUT_BINDING_TAG_8616,
    call_stack_context_layout_8616,
)
from inertia.lowering.call_stack_inputs import lower_call_stack_inputs_8616
from inertia.lowering.entry_stack_pointer_capture import observe_entry_stack_pointer_capture_8616
from inertia.lowering.gp_register_state import runtime_gp_state_expr_8616
from inertia.pipeline.call_stack_input_outcome import CallStackInputFailure8616, CallStackInputStatus8616
from inertia.semantics.call_stack_effects import materialize_call_stack_effects_8616
from inertia.validation.validation_call_stack_inputs import validate_call_stack_inputs_8616
from tests.semantics.test_call_stack_coordinates import _world


def _fixture(*, returns_call_value: bool = True, code: bytes | None = None, callsite: int = 0x1000,
             argument=None, target_addr: int = 0x1008, target_arguments=()):
    """``argument`` is a C expression or, when it needs the codegen, a callable of it."""
    after_call = "83c001" if returns_call_value else "b80700"
    if code is None:
        code = bytes.fromhex(f"e80500 {after_call} c3 90 89e0c3")
    project, function, source, summary = _world(code, callsite)
    source = materialize_call_stack_effects_8616(source, {callsite: summary}, project=project).function
    indices = count()
    codegen = SimpleNamespace(project=project, next_node_idx=lambda: next(indices),
        next_ident=lambda name: name, display_vvar_ids=False, cstyle_null_cmp=False,
        stmt_comments={}, expr_comments={}, display_block_addrs=False,
        use_compound_assignments=False, prettify_thiscall=False, show_casts=True,
        const_formats={}, max_str_len=2048, kb=project.kb, _func=function,
        default_simtype_from_bits=lambda bits, signed=False: SimTypeNum(bits, signed).with_arch(project.arch))
    root = c.CStatements([], codegen=codegen)
    codegen.cfunc = SimpleNamespace(addr=0x1000, statements=root, variables_in_use={},
        variable_manager=project.kb.variables[0x1000], refresh=lambda: None)
    codegen._variables_in_use = codegen.cfunc.variables_in_use
    codegen._inertia_vex_ir_artifact = source
    # This frontend may retain a conditional call target outside CFG discovery.
    # Keep native project identity without changing the CFG's function census.
    target = Function(project.kb.functions, target_addr, name="callee")
    target.prototype = SimTypeFunction(list(target_arguments), SimTypeShort(False)).with_arch(project.arch)
    codegen.test_summary = summary
    invoked = c.CFunctionCall("callee", target, [] if argument is None else [argument(codegen) if callable(argument) else argument],
                             tags={"ins_addr": callsite}, codegen=codegen)
    root.statements = [c.CReturn(c.CBinaryOp("Add", invoked,
        c.CConstant(1, SimTypeInt(False), codegen=codegen), codegen=codegen), codegen=codegen)]
    if not returns_call_value:
        root.statements = [c.CExpressionStatement(invoked, codegen=codegen), c.CReturn(c.CConstant(7, SimTypeShort(False).with_arch(project.arch),
                                                        codegen=codegen), codegen=codegen)]
    return codegen, invoked


def test_word_arguments_require_the_exact_outgoing_byte_stores():
    from angr.sim_type import SimTypeChar
    from angr.sim_variable import SimStackVariable

    from inertia.alias.call_stack_positions import CallStackPosition8616
    from inertia.lowering.call_stack_word_arguments import project_call_stack_word_arguments_8616
    from inertia.semantics.callsite_summary import CallsiteSummary8616

    codegen, call = _fixture(returns_call_value=False, target_arguments=(SimTypeShort(False), SimTypeShort(False)))
    position = CallStackPosition8616(0x1000, 0x1000, 4, 0x1004, 0x1008, 0x1007, 2, -4, -6, -4)
    summary = CallsiteSummary8616(
        0x1004, 0x1008, 0x1007, "near", 2, (2, 2), 4, None, False,
        push_arg_instruction_addrs=(0x1000, 0x1002),
    )
    byte = SimTypeChar(False).with_arch(codegen.project.arch)
    stores = []
    for offset, site in ((-2, 0x1000), (-1, 0x1000), (-4, 0x1002), (-3, 0x1002)):
        stack = SimStackVariable(offset, 1, base="bp", region=0x1000)
        lhs = c.CVariable(stack, variable_type=byte, codegen=codegen)
        stores.append(c.CAssignment(lhs, c.CConstant(offset & 0xff, byte, codegen=codegen),
                                    codegen=codegen, tags={"ins_addr": site}))
    body = c.CStatements([*stores, call], codegen=codegen)
    args = project_call_stack_word_arguments_8616(codegen, call, (body,), position, summary)
    assert args is not None
    assert len(args) == 2
    assert args[0].expr.lhs.lhs.expr is stores[2].lhs
    assert args[1].expr.lhs.lhs.expr is stores[0].lhs
    assert args[0].expr.lhs.rhs.value == 0xff
    stores[-1].tags["ins_addr"] = 0x1003
    assert project_call_stack_word_arguments_8616(codegen, call, (body,), position, summary) is None


def _wrapper(codegen):
    return codegen.cfunc.statements.statements[-1].retval.lhs


@pytest.mark.parametrize("entry", [0x8000, 0x12348000, 0x12349000, 0x12340000])
def test_generated_call_receives_machine_entry_word(tmp_path: Path, entry: int):
    """The original C call runs once with SP-2, preserving arbitrary upper ESP."""
    codegen, _ = _fixture()
    before = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
    assert before.materialized_count == 0 and before.issues
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    report = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
    assert report.materialized_count == 1 and not report.issues
    assert report.root is not codegen.cfunc.statements
    assert call_stack_context_layout_8616(_wrapper(codegen)) is not None
    declarations = '\n'.join(f'{value.type.c_repr()} {value.c_repr()};'
                             for value in codegen.cfunc.variables_in_use.values())
    text = f'''#include <stdint.h>
#include <stdio.h>
uint32_t inertia_esp={entry};
unsigned calls=0;
unsigned short callee(void) {{ ++calls; return inertia_esp & 0xffff; }}
unsigned short caller(void) {{ {declarations}
{codegen.cfunc.statements.c_repr()}
}}
int main(void) {{ unsigned value=caller(); printf("%u %u %u\\n",value,calls,inertia_esp >> 16); }}
'''
    path = tmp_path / 'bound.c'
    path.write_text(text)
    compiler = shutil.which('gcc')
    assert compiler is not None
    compiled = subprocess.run([compiler, '-std=c11', str(path), '-o', str(tmp_path / 'bound')], capture_output=True, text=True)
    assert compiled.returncode == 0, compiled.stderr + text
    executed = subprocess.run([str(tmp_path / 'bound')], capture_output=True, text=True, check=True)
    assert tuple(map(int, executed.stdout.split())) == ((entry - 1) & 0xffff, 1, entry >> 16)
    repeated = lower_call_stack_inputs_8616(codegen)
    assert repeated is not None and not repeated.changed
    assert len(codegen.cfunc.variables_in_use) == 2


@pytest.mark.parametrize('mutation', ['position', 'pre_value', 'post_value', 'upper_bits', 'order', 'result', 'capture', 'signed_cast'])
def test_binding_tampering_is_not_normalized(mutation):
    """A correct marker never authorizes a wrong source input or C state write."""
    codegen, _ = _fixture()
    lower_call_stack_inputs_8616(codegen)
    wrapper = _wrapper(codegen)
    layout = call_stack_context_layout_8616(wrapper)
    assert layout is not None
    if mutation == 'position':
        marker = layout.marker
        wrapper.tags[CALL_STACK_INPUT_BINDING_TAG_8616] = replace(marker,
            authority=replace(marker.authority, callee_entry_offset=0))
    elif mutation in {'pre_value', 'post_value'}:
        assignment = layout.pre_write if mutation == 'pre_value' else layout.post_write
        assignment.rhs = c.CConstant(0, SimTypeInt(False), codegen=codegen)
    elif mutation == 'upper_bits':
        capture = observe_entry_stack_pointer_capture_8616(codegen, codegen._inertia_vex_ir_artifact)
        assert capture is not None
        layout.post_write.rhs = capture.value
    elif mutation == 'order':
        wrapper.stmts.statements[0], wrapper.stmts.statements[-1] = wrapper.stmts.statements[-1], wrapper.stmts.statements[0]
    elif mutation == 'result':
        wrapper.expr = c.CConstant(1, SimTypeInt(False), codegen=codegen)
    elif mutation == 'capture':
        codegen.cfunc.statements.statements[0].rhs = c.CConstant(0x8000, SimTypeInt(False), codegen=codegen)
    else:
        capture = observe_entry_stack_pointer_capture_8616(codegen, codegen._inertia_vex_ir_artifact)
        assert capture is not None
        word = c.CTypeCast(capture.value.type, SimTypeShort(True), capture.value, codegen=codegen)
        parent = runtime_gp_state_expr_8616('esp', codegen=codegen, function_addr=0x1000)
        high = c.CBinaryOp('And', parent, c.CConstant(0xffff0000, SimTypeInt(False), codegen=codegen), codegen=codegen)
        layout.post_write.rhs = c.CBinaryOp('Or', high, word, codegen=codegen)
    report = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
    assert report.issues
    assert report.materialized_count == 0


def test_unknown_call_position_keeps_original_tree():
    """A source CALL without frame/body proof never gets a guessed two-byte input."""
    codegen, call = _fixture()
    source = codegen._inertia_vex_ir_artifact
    codegen._inertia_vex_ir_artifact = replace(source, blocks=tuple(replace(block, instrs=tuple(
        replace(instruction, call_stack_effect=None) if instruction.op == 'CALL' else instruction
        for instruction in block.instrs)) for block in source.blocks))
    original = codegen.cfunc.statements
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None and result.failure is CallStackInputFailure8616.POSITION_UNPROVEN
    assert not result.changed and not codegen.cfunc.variables_in_use
    assert codegen.cfunc.statements is original and call.args == []
    assert validate_call_stack_inputs_8616(codegen, original).issues


def test_unowned_retained_sp_read_refuses_atomic_lowering():
    """Introducing call writes cannot silently retime an unproved SP live-in."""
    codegen, _ = _fixture()
    original = codegen.cfunc.statements
    returned = original.statements[-1]
    returned.retval.rhs = runtime_gp_state_expr_8616('sp', codegen=codegen, function_addr=0x1000)
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None and result.failure is CallStackInputFailure8616.UNOWNED_SP_USE
    assert not result.changed and not codegen.cfunc.variables_in_use
    assert codegen.cfunc.statements is original


@pytest.mark.parametrize('scope', ['project', 'root', 'declaration'])
def test_context_cannot_borrow_a_different_scope_or_declaration(scope):
    """A semantic view cannot trust foreign roots, projects or changed local types."""
    codegen, _ = _fixture()
    lower_call_stack_inputs_8616(codegen)
    root = codegen.cfunc.statements
    if scope == 'project':
        codegen.project = object()
    elif scope == 'root':
        root = c.CStatements(list(root.statements), codegen=codegen)
    else:
        manager = codegen.cfunc.variable_manager
        codegen.cfunc.variable_manager = SimpleNamespace(set_variable_type=manager.set_variable_type,
            get_variable_type=lambda _variable: SimTypeInt(False).with_arch(codegen.project.arch))
    report = validate_call_stack_inputs_8616(codegen, root)
    assert report.issues and report.materialized_count == 0


def test_unverified_contexts_still_project_their_original_calls():
    """Summary families name an owned context by its original call whether or not it verifies.

    A compared boundary can verify its contexts on one side only (the entry-SP
    capture is not published yet on the baseline). The wrapper and its
    original call are one value in two representations, so the observed tree
    must not depend on which side could verify; the issues still are.
    """
    from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616

    codegen, _ = _fixture()
    lower_call_stack_inputs_8616(codegen)
    root = codegen.cfunc.statements
    assert call_stack_context_layout_8616(_wrapper(codegen)) is not None
    manager = codegen.cfunc.variable_manager
    codegen.cfunc.variable_manager = SimpleNamespace(set_variable_type=manager.set_variable_type,
        get_variable_type=lambda _variable: SimTypeInt(False).with_arch(codegen.project.arch))

    report = validate_call_stack_inputs_8616(codegen, root)

    assert report.issues and report.materialized_count == 0
    assert report.root is not root
    projected = list(_iter_c_nodes_deep_8616(report.root))
    assert [node for node in projected if isinstance(node, c.CMultiStatementExpression)] == []
    calls = [node for node in projected if isinstance(node, c.CFunctionCall)]
    assert len(calls) == 1 and calls[0].args == []
    # The projection is a view: the live tree keeps its wrapper.
    assert isinstance(_wrapper(codegen), c.CMultiStatementExpression)


def test_binding_metadata_is_part_of_actual_output_snapshot():
    """Source context changes remain visible even when the rendered C is unchanged."""
    from inertia.pipeline.structured_ast_output import observe_structured_ast_output_8616
    from tests.pipeline.test_structured_ast_output import _actual_ast

    codegen, _ = _fixture()
    lower_call_stack_inputs_8616(codegen)
    marker = _wrapper(codegen).tags[CALL_STACK_INPUT_BINDING_TAG_8616]
    actual, constant = _actual_ast()
    constant.tags['binding'] = marker
    first = observe_structured_ast_output_8616(actual)
    assert first.complete and first.snapshot is not None
    constant.tags['binding'] = replace(marker, authority=replace(marker.authority, callee_entry_offset=-4))
    second = observe_structured_ast_output_8616(actual)
    assert second.complete and second.snapshot is not None
    assert first.snapshot.digest != second.snapshot.digest


def test_capture_backs_gp_lowered_esp_reads_in_loops():
    """A present entry-SP capture owns the GP-lowering's esp materializations.

    ``lower_architectural_gp_register_state`` materializes live-in esp reads
    into canonical esp-lane runtime-state CVariables throughout the tree
    (loop bodies included) BEFORE the entry-SP capture machinery publishes
    its owning assignment. When the capture publication exists, those reads
    are projections of the captured entry value and the unowned gate must
    accept them; without the capture the same tree still refuses (the
    existing no-capture control).
    """
    from angr.sim_variable import SimMemoryVariable

    from inertia.lowering.call_stack_inputs import _has_unowned_sp

    codegen, _ = _fixture()
    esp_lane = c.CVariable(
        SimMemoryVariable(0x10018, 4, name='inertia_esp', region=0x1000,
                          category='inertia_gp_register_state'),
        variable_type=SimTypeInt(False), codegen=codegen)
    loop_body = c.CStatements(
        [c.CExpressionStatement(esp_lane, codegen=codegen)], codegen=codegen)
    loop = c.CWhileLoop(c.CConstant(1, SimTypeInt(False), codegen=codegen),
                         loop_body, codegen=codegen)
    root = c.CStatements([c.CExpressionStatement(loop, codegen=codegen)],
                         codegen=codegen)

    # Without a capture the loop's esp read is unowned.
    assert _has_unowned_sp(root, ())
    # With a present capture publication the esp-lane read is backed by it.
    assert not _has_unowned_sp(
        root, (), esp_lane_addr=0x10018, esp_lane_region=0x1000)
    # A foreign-region esp lookalike is NOT backed by this function's capture.
    foreign = c.CVariable(
        SimMemoryVariable(0x10018, 4, name='inertia_esp', region=0x2000,
                          category='inertia_gp_register_state'),
        variable_type=SimTypeInt(False), codegen=codegen)
    foreign_root = c.CStatements(
        [c.CExpressionStatement(foreign, codegen=codegen)], codegen=codegen)
    assert _has_unowned_sp(
        foreign_root, (), esp_lane_addr=0x10018, esp_lane_region=0x1000)


def test_validation_shares_the_runtime_sp_ownership_rule():
    """Independent validation applies the materializing gate's runtime-SP rule.

    The validator used to own the capture assignment and verified contexts
    only, refusing the capture-backed esp lane and the GP-lowering's pinned
    materializations that the gate itself accepts; every such tree then ended
    ``call_stack_input_invalid``. Both now consume the contracts owner's scope.
    """
    from angr.sim_variable import SimMemoryVariable

    from inertia.lowering.runtime_sp_ownership import (
        RuntimeSPOwnershipScope8616,
        runtime_sp_ownership_scope_8616,
        unowned_runtime_sp_observations_8616,
    )
    from inertia.validation.validation_call_stack_inputs import _unowned_sp_use

    def lane(region: int) -> c.CVariable:
        return c.CVariable(
            SimMemoryVariable(0x10018, 4, name='inertia_esp', region=region,
                              category='inertia_gp_register_state'),
            variable_type=SimTypeInt(False), codegen=codegen)

    codegen, _ = _fixture()
    root = c.CStatements([c.CExpressionStatement(lane(0x1000), codegen=codegen)], codegen=codegen)
    capture = SimpleNamespace(assignment=c.CConstant(0, SimTypeInt(False), codegen=codegen))

    # No capture: the lane read has no owner and both gates refuse it.
    assert _unowned_sp_use(codegen, 0x1000, root, None, ())
    assert unowned_runtime_sp_observations_8616(root, (), runtime_sp_ownership_scope_8616(codegen, 0x1000, None))
    # A present capture backs this function's canonical lane.
    assert not _unowned_sp_use(codegen, 0x1000, root, capture, ())
    # The scope is derived once: slot and region follow the capture's presence.
    scope = runtime_sp_ownership_scope_8616(codegen, 0x1000, capture)
    assert (scope.esp_lane_addr, scope.esp_lane_region) == (0x10018, 0x1000)
    # A foreign-region lookalike is backed by no capture of this function.
    foreign = c.CStatements([c.CExpressionStatement(lane(0x2000), codegen=codegen)], codegen=codegen)
    assert _unowned_sp_use(codegen, 0x1000, foreign, capture, ())
    # The GP-lowering owner's pinned materialization is owned without a capture.
    pinned = lane(0x1000)
    pinned_root = c.CStatements([c.CExpressionStatement(pinned, codegen=codegen)], codegen=codegen)
    codegen._inertia_gp_materialized_lane_nodes_8616 = (pinned,)
    assert not _unowned_sp_use(codegen, 0x1000, pinned_root, None, ())
    # An allowed owner node (a verified context) owns the observation under it.
    codegen._inertia_gp_materialized_lane_nodes_8616 = ()
    context = SimpleNamespace(wrapper=c.CExpressionStatement(pinned, codegen=codegen))
    assert not _unowned_sp_use(codegen, 0x1000, pinned_root, None, (context,))
    assert RuntimeSPOwnershipScope8616(-1, -1, ()).esp_lane_addr == -1


def test_displaced_entry_capture_still_refuses_inside_loop():
    """A capture pushed into a loop body is conditional and must refuse.

    Sibling lowerings legitimately prepend entry-block statements and
    displace the capture off position zero; the observer accepts any
    top-level entry-block position, but a capture inside a nested body
    (loop) is not entry evidence and `_existing_capture_value_8616`
    must still return None for it.
    """
    from angr.sim_variable import SimMemoryVariable

    from inertia.lowering.entry_stack_pointer_capture import (
        _CAPTURE_TAG,
        EntryStackPointerCapture8616,
        _existing_capture_value_8616,
    )

    codegen, _ = _fixture()
    capture_lhs = c.CVariable(
        SimMemoryVariable(0x10018, 4, name='inertia_esp', region=0x1000,
                          category='inertia_gp_register_state'),
        variable_type=SimTypeInt(False), codegen=codegen)
    capture_rhs = runtime_gp_state_expr_8616('sp', codegen=codegen, function_addr=0x1000)
    capture = c.CAssignment(capture_lhs, capture_rhs, codegen=codegen,
                             tags={_CAPTURE_TAG: EntryStackPointerCapture8616(0x1000, ())})
    loop = c.CWhileLoop(c.CConstant(1, SimTypeInt(False), codegen=codegen),
                         c.CStatements([capture], codegen=codegen), codegen=codegen)
    root = c.CStatements([c.CExpressionStatement(loop, codegen=codegen)],
                         codegen=codegen)
    codegen.cfunc.statements = root
    observed = _existing_capture_value_8616(codegen.cfunc, capture, capture_rhs)
    assert observed is None


def test_ledger_binds_declared_lane_callee_at_identity_gate():
    """The CLI call-site ledger authenticates an unbound structured CALL.

    A declared-lane call reaches the identity gate with ``callee_func=None``
    (its target expression is not a codegen constant) even though the
    position authority just proved the site. The CLI ``_call_sites`` ledger
    on the current decompile function records that same decoded CALL head,
    so a ledger hit at the authority's own site binds the KB Function with
    the project on the private slot the universal target resolver reads.
    Without the ledger entry, the current-function attribute, or the KB
    target the call stays unbound and the gate refuses unchanged.
    """
    from inertia.lowering.call_stack_inputs import _bind_site_callee_from_ledger_8616

    codegen, _ = _fixture()
    project = codegen.project
    function = codegen._func
    function._call_sites[0x1000] = (0x1008, 0x1003)
    project._inertia_current_decompile_function_8616 = function
    # The CLI ledger records CFG-discovered targets, which live in the KB
    # function manager; the fixture's direct Function construction does not
    # register one, so register the callee the way discovery would.
    project.kb.functions.function(addr=0x1008, name="callee", create=True)

    # Green: ledger + KB function at the authority's site bind the callee.
    unbound = c.CFunctionCall("callee", None, [], tags={"ins_addr": 0x1000}, codegen=codegen)
    assert _bind_site_callee_from_ledger_8616(codegen, unbound, 0x1000)
    assert unbound.callee_func is not None
    assert unbound.callee_func.addr == 0x1008
    assert unbound.callee_func.project is project

    # Red 1: a site absent from the ledger stays unbound.
    bare = c.CFunctionCall("callee", None, [], tags={"ins_addr": 0x1000}, codegen=codegen)
    assert not _bind_site_callee_from_ledger_8616(codegen, bare, 0x1010)
    assert bare.callee_func is None

    # Red 2: a ledger target the KB does not hold must not be invented.
    function._call_sites[0x1010] = (0x9999, 0x1013)
    absent = c.CFunctionCall("callee", None, [], tags={"ins_addr": 0x1010}, codegen=codegen)
    assert not _bind_site_callee_from_ledger_8616(codegen, absent, 0x1010)
    assert absent.callee_func is None

    # Red 3: no current decompile function on the project stays unbound.
    del project._inertia_current_decompile_function_8616
    orphan = c.CFunctionCall("callee", None, [], tags={"ins_addr": 0x1000}, codegen=codegen)
    assert not _bind_site_callee_from_ledger_8616(codegen, orphan, 0x1000)
    assert orphan.callee_func is None


def test_unbound_declared_call_identity_uses_ledger_at_gate():
    """End-to-end gate behavior: the ledger decides the CALL_IDENTITY refusal.

    The same lowered tree with ``callee_func=None`` refuses CALL_IDENTITY
    without a ledger record, and passes the identity check once the CLI
    ledger names the authority-proved target for the exact site.
    """
    codegen, _bound = _fixture()
    project = codegen.project
    function = codegen._func
    project._inertia_current_decompile_function_8616 = function
    project.kb.functions.function(addr=0x1008, name="callee", create=True)
    unbound = c.CFunctionCall("callee", None, [], tags={"ins_addr": 0x1000}, codegen=codegen)
    returned = codegen.cfunc.statements.statements[-1]
    returned.retval.lhs = unbound

    # Red: no ledger record -> the unbound call refuses CALL_IDENTITY.
    function._call_sites.clear()
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None and result.failure is CallStackInputFailure8616.CALL_IDENTITY
    assert not result.changed

    # Green: the ledger record at the authority's site authenticates it.
    function._call_sites[0x1000] = (0x1008, 0x1003)
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None and result.failure is not CallStackInputFailure8616.CALL_IDENTITY


def test_consumed_probe_callsite_is_counted_not_refused_at_gate():
    """The identity gate counts a probe-consumed site instead of refusing.

    After the fixed stack-probe owner removes the probe call under typed
    facts and publishes the consumed-callsite record, the gate must verify
    that site as consumed (closed census, ``probe_consumed_count``=1,
    MATERIALIZED verdict) instead of refusing CALL_IDENTITY. The identical
    call-free tree without the owner record still refuses.
    """
    from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616

    codegen, _ = _fixture()
    project = codegen.project
    function = codegen._func
    project._inertia_current_decompile_function_8616 = function
    project.kb.functions.function(addr=0x1008, name="callee", create=True)
    first = lower_call_stack_inputs_8616(codegen)
    assert first is not None and first.failure is None

    # Simulate the probe owner consuming the only call: drop the statement
    # carrying calls (the materialized wrapper), keep the entry capture.
    root = codegen.cfunc.statements
    call_free = [statement for statement in root.statements
                 if not any(isinstance(node, c.CFunctionCall)
                            for node in _iter_c_nodes_deep_8616(statement))]
    assert len(call_free) == len(root.statements) - 1
    root.statements = call_free

    # Red first: without the owner record the call-free tree refuses.
    codegen._inertia_probe_consumed_callsites_8616 = frozenset()
    refused = lower_call_stack_inputs_8616(codegen)
    assert refused is not None and refused.failure is CallStackInputFailure8616.CALL_IDENTITY

    # Green: the owner's typed record verifies the site as consumed.
    codegen._inertia_probe_consumed_callsites_8616 = frozenset({0x1000})
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None and result.failure is None
    assert result.stats.probe_consumed_count == 1
    assert result.stats.materialized_count == 1
    assert result.status is CallStackInputStatus8616.MATERIALIZED


def _pointer_argument_fixture():
    """A caller passing `&local` (`lea ax,[bp-4]; push ax; call`) with the callee purging two bytes."""
    from angr.sim_type import SimTypePointer
    from angr.sim_variable import SimStackVariable

    from inertia.lowering.stack_variable_coordinates import (
        record_stack_variable_coordinate_projection_8616,
    )

    code = bytes.fromhex("55 8bec 8d46fc 50 e80600 8be5 5d c3")
    code += bytes(0x1010 - 0x1000 - len(code)) + bytes.fromhex("c20200")

    def argument(codegen):
        """`&local` with the local's machine-BP projection recorded on the codegen."""
        variable = SimStackVariable(-4, 2, base="bp", name="local")
        local = c.CVariable(variable, variable_type=SimTypeShort(False), codegen=codegen)
        record_stack_variable_coordinate_projection_8616(
            codegen, variable=variable, cvar=local, bp_offset=-4, entry_sp_offset=-4, size=2,
        )
        return c.CUnaryOp("Reference", local, codegen=codegen)

    codegen, call = _fixture(returns_call_value=False, code=code, callsite=0x1007, argument=argument,
                             target_addr=0x1010, target_arguments=[SimTypePointer(SimTypeShort(False))])
    return codegen, call, codegen.test_summary


def test_final_guard_judges_the_call_a_wrapper_makes():
    """The absolute final guard names an owned call context by its original call.

    The wrapper evaluates `&local` into a carrier and calls with the carrier.
    The argument-source family must see the call the wrapper makes (the BP
    address), the same logical view the summary collector uses; the raw tree
    shows only the carrier and refuses every such call.
    """
    from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
    from inertia.validation.tail_validation import refresh_x86_16_final_semantic_validation_8616
    from inertia.validation.validation_call_argument_sources import call_argument_source_stack_dependencies_8616
    from inertia.validation.validation_call_stack_inputs import validate_call_stack_inputs_8616

    codegen, call, summary = _pointer_argument_fixture()
    codegen._inertia_callsite_summaries = {id(call): summary}
    assert call_argument_source_stack_dependencies_8616(summary) == ((-4,),)
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    wrappers = [node for node in _iter_c_nodes_deep_8616(codegen.cfunc.statements)
                if isinstance(node, c.CMultiStatementExpression)]
    assert len(wrappers) == 1
    layout = call_stack_context_layout_8616(wrappers[0])
    assert layout is not None
    # The live tree passes a carrier; the BP address is only the carrier's source.
    assert isinstance(layout.call.args[0], c.CVariable)
    assert validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements).materialized_count == 1

    report = refresh_x86_16_final_semantic_validation_8616(codegen.project, codegen, persist_failures=False)

    assert report.call_argument_classes.passed
    assert report.call_argument_classes.materialized_count == 1


def test_a_wrapper_argument_may_address_a_field_of_a_frame_object():
    """A call-context wrapper whose argument is `&object.field` keeps its layout.

    A call-addressed frame object turns the addressed local into a struct, so
    the wrapper's argument becomes `&local.field_0`. The layout and the
    independent validation must still name the call the wrapper makes.
    """
    from angr.sim_type import SimStruct
    from angr.sim_variable import SimStackVariable

    from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616, _replace_c_children_8616
    from inertia.validation.validation_call_stack_inputs import validate_call_stack_inputs_8616

    codegen, _call, _summary = _pointer_argument_fixture()
    result = lower_call_stack_inputs_8616(codegen)
    assert result.status is CallStackInputStatus8616.MATERIALIZED
    wrapper = next(
        node for node in _iter_c_nodes_deep_8616(codegen.cfunc.statements)
        if isinstance(node, c.CMultiStatementExpression)
    )
    struct_type = SimStruct(
        {"field_0": SimTypeShort(False), "field_2": SimTypeShort(False)},
        name="inertia_stack_object_4_0w2_2w2", pack=True,
    )

    def address_field(node):
        """Turn `&local` into `&local.field_0`, as the frame-object pass does."""
        if (
            isinstance(node, c.CUnaryOp) and node.op == "Reference"
            and isinstance(node.operand, c.CVariable)
            and isinstance(node.operand.variable, SimStackVariable)
        ):
            field = c.CVariableField(
                node.operand, c.CStructField(struct_type, 0, "field_0", codegen=codegen),
                var_is_ptr=False, codegen=codegen,
            )
            return c.CUnaryOp("Reference", field, codegen=codegen)
        return node

    assert _replace_c_children_8616(wrapper, address_field)

    layout = call_stack_context_layout_8616(wrapper)

    assert layout is not None
    assert isinstance(layout.original_arguments[0].operand, c.CVariableField)
    report = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
    assert report.materialized_count == 1
    assert report.issues == ()
    assert report.root is not codegen.cfunc.statements


def test_a_renumbered_entry_capture_rebinds_the_original_arguments():
    """A regenerated tree re-materializes each stale context with the arguments it evaluated.

    A regeneration that renumbers the entry capture leaves this owner's own
    wrappers stale: they are unwrapped to their retained calls and materialized
    again over the current capture. The stale wrapper's argument temporaries go
    with their assignments, so each call must go back to the arguments the
    wrapper evaluated — the projection the replay uses — never to the dropped
    temporaries, which would leave the callee reading unassigned storage.
    """
    from angr.sim_variable import SimTemporaryVariable

    from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616, _replace_c_children_8616

    codegen, _call, _summary = _pointer_argument_fixture()
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED

    def wrapper_of(root):
        """The one call context of this function."""
        return next(node for node in _iter_c_nodes_deep_8616(root)
                    if isinstance(node, c.CMultiStatementExpression))

    layout = call_stack_context_layout_8616(wrapper_of(codegen.cfunc.statements))
    assert layout is not None
    original = layout.original_arguments[0]
    capture = observe_entry_stack_pointer_capture_8616(codegen, codegen._inertia_vex_ir_artifact)
    assert capture is not None
    # A regeneration publishes the entry capture again under a new temporary and
    # re-points every read; the wrappers keep the markers they were published with.
    entry = capture.value
    fresh = SimTemporaryVariable(entry.variable.tmp_id + 50, 2)
    replacement = c.CVariable(fresh, variable_type=entry.type, codegen=codegen)
    codegen.cfunc.variables_in_use[fresh] = replacement
    codegen.cfunc.variable_manager.set_variable_type(fresh, replacement.type)
    assert _replace_c_children_8616(codegen.cfunc.statements, lambda node: replacement if node is entry else node)

    result = lower_call_stack_inputs_8616(codegen)

    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    rebound = call_stack_context_layout_8616(wrapper_of(codegen.cfunc.statements))
    assert rebound is not None
    assert rebound.marker.entry_tmp_id == fresh.tmp_id
    assert rebound.original_arguments[0].c_repr() == original.c_repr()
    assert rebound.original_arguments[0].c_repr().startswith('&')
    report = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
    assert report.materialized_count == 1
    assert report.issues == ()
