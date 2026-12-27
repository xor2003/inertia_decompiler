"""Keep the connection between a call and its stack store across SP publication."""

from dataclasses import replace

import pytest
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimStackVariable

from inertia.lowering.call_stack_inputs import lower_call_stack_inputs_8616
from inertia.lowering.real_mode_linear_low_half import _tree_has_zero_arg_call_return_assignment_8616
from inertia.pipeline.call_stack_input_outcome import CallStackInputStatus8616
from tests.lowering.test_call_stack_inputs import _fixture, _wrapper
from tests.lowering.test_x86_16_call_return_stack_stores import _zero_arg_fact

pytestmark = pytest.mark.decompiler


def test_store_follows_only_the_saved_result_of_the_original_call() -> None:
    """SP installation and restoration preserve a single exact word result."""
    codegen, call = _fixture()
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    wrapper = _wrapper(codegen)
    project = codegen.project
    dst = c.CVariable(
        SimStackVariable(-2, 2, base="bp", name="local_2", region=0x1000),
        variable_type=SimTypeShort(False).with_arch(project.arch),
        codegen=codegen,
    )
    fact = replace(
        _zero_arg_fact(), width=2, ins_addr=0x1003, source_call_ins_addr=0x1000,
        source_call_name=call.callee_func.name, source_call_target=call.callee_func.addr,
    )
    store = c.CAssignment(dst, wrapper, codegen=codegen, tags={"ins_addr": 0x1003})
    root = c.CStatements([store], codegen=codegen)
    matches = _tree_has_zero_arg_call_return_assignment_8616
    assert matches(root, project, fact, dst)
    assert not matches(root, project, replace(fact, source_call_ins_addr=0x1001), dst)
    assert not matches(root, project, replace(fact, source_call_target=0x1020), dst)
    assert not matches(root, project, replace(fact, width=1), dst)
    wrapper.expr = c.CConstant(1, dst.type, codegen=codegen)
    assert not matches(root, project, fact, dst)
