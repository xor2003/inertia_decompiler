"""Call result temporaries must follow proven changes to native C word types."""

import pytest
from angr.sim_type import (
    SimTypeFunction,
    SimTypeInt,
    SimTypeLong,
    SimTypePointer,
    SimTypeShort,
)

from inertia.lowering.call_stack_input_contracts import (
    call_stack_context_layout_8616,
    saved_call_context_result_8616,
)
from inertia.lowering.call_stack_inputs import lower_call_stack_inputs_8616
from inertia.pipeline.call_stack_input_outcome import CallStackInputFailure8616, CallStackInputStatus8616
from inertia.validation.validation_call_stack_inputs import validate_call_stack_inputs_8616
from tests.lowering.test_call_stack_inputs import _fixture, _wrapper

pytestmark = pytest.mark.decompiler


@pytest.mark.parametrize(
    ("refinement", "lossless"),
    [
        pytest.param(SimTypeShort(False), True, id="unsigned-word"),
        pytest.param(SimTypeShort(True), False, id="signed-word"),
        pytest.param(SimTypeShort(False, label="opaque"), False, id="named-type"),
        pytest.param(SimTypeShort(False, qualifier=["volatile"]), False, id="qualified-word"),
        pytest.param(SimTypeLong(False), False, id="wider-result"),
        pytest.param(SimTypePointer(SimTypeShort(False)), False, id="near-pointer"),
    ],
)
def test_regenerated_call_result_keeps_its_exact_declared_type(refinement, lossless):
    """Only a range-preserving word refinement can replay an authentic context."""
    codegen, invoked = _fixture()
    target = invoked.callee_func
    target.prototype = SimTypeFunction([], SimTypeInt(False)).with_arch(codegen.project.arch)
    first = lower_call_stack_inputs_8616(codegen)
    assert first is not None and first.status is CallStackInputStatus8616.MATERIALIZED
    prior = _wrapper(codegen)
    assert call_stack_context_layout_8616(prior) is not None
    assert type(prior.expr.type) is SimTypeInt

    target.prototype = SimTypeFunction([], refinement).with_arch(codegen.project.arch)
    assert call_stack_context_layout_8616(prior) is None
    assert validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements).issues
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None
    if not lossless:
        assert result.failure is CallStackInputFailure8616.INVALID_BINDING
        assert _wrapper(codegen) is prior
        return

    assert result.status is CallStackInputStatus8616.MATERIALIZED
    fresh = _wrapper(codegen)
    assert fresh is not prior
    assert call_stack_context_layout_8616(fresh) is not None
    saved = saved_call_context_result_8616(fresh)
    assert saved is not None
    _, assignment, call = saved
    assert call is invoked
    assert type(call.type) is SimTypeShort and not call.type.signed
    assert fresh.expr.type == assignment.lhs.type == call.type
    validation = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
    assert validation.materialized_count == 1 and not validation.issues
