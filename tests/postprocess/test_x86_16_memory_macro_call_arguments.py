"""A runtime memory macro is not a call site: its argument is never a pushed call argument.

A load through a stack slot is emitted as a call to a runtime macro such as ``PTR_U16``. The
node carries its owned helper marker and has no machine CALL and no callsite summary. The
callee-saved register stores that precede it in the body are not arguments pushed for a call,
so the callsite stack-argument materializer must not rematerialize the macro's argument (the
loaded slot) from them.
"""

from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CConstant,
    CExpressionStatement,
    CFunctionCall,
    CStatements,
    CVariable,
)
from angr.sim_type import SimTypeChar, SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable

from inertia.lowering.call_argument_carrier_liveness import call_argument_setup_is_proven_dead_8616
from inertia.postprocess.decompiler_postprocess_calls import (
    _CallsiteStackArgsMaterializer8616,
    _bind_call_argument_setup_liveness_classifier_8616,
    _materialize_callsite_stack_arguments_8616,
)
from inertia.semantics.callsite_summary import CallsiteSummary8616
from tests.lowering.test_x86_16_stack_probe_return_state_regression import _DummyCodegen, _project

_FUNCTION_ADDR = 0x1F60
_PROBE_ADDR = 0x237A


class _Codegen(_DummyCodegen):
    """Minimal codegen surface the materializer reads."""

    cfunc: SimpleNamespace
    _inertia_callsite_summaries: dict[int, CallsiteSummary8616]


def _probe_then_saved_register_then_macro_load(with_summary: bool) -> tuple[_Codegen, CFunctionCall, CAssignment]:
    """Return a codegen holding a probe call, a saved-register store and a macro load."""
    project = _project()
    codegen = _Codegen(project)
    _bind_call_argument_setup_liveness_classifier_8616(codegen, call_argument_setup_is_proven_dead_8616)
    word = SimTypeShort(False)
    byte = SimTypeChar(False)
    probe_call = CFunctionCall("probe", SimpleNamespace(name="probe"), [], codegen=codegen)
    saved_si_high = CVariable(
        SimStackVariable(-7, 1, base="bp", name="local_5", region=_FUNCTION_ADDR),
        variable_type=byte,
        codegen=codegen,
    )
    si = CVariable(
        SimRegisterVariable(project.arch.registers["si"][0], 2, name="inertia_si"),
        variable_type=word,
        codegen=codegen,
    )
    store = CAssignment(
        saved_si_high,
        CFunctionCall(
            "HIGH_BYTE",
            SimpleNamespace(name="HIGH_BYTE"),
            [si, CConstant(0xFFFF, word, codegen=codegen), CConstant(8, word, codegen=codegen)],
            codegen=codegen,
        ),
        codegen=codegen,
    )
    argument_slot = CVariable(
        SimStackVariable(4, 2, base="bp", name="arg_4", region=_FUNCTION_ADDR),
        variable_type=word,
        codegen=codegen,
    )
    # The producer (lowering's stack value projection) tags the node and sets no callee.
    load = CFunctionCall(
        "PTR_U16",
        None,
        [argument_slot],
        tags={"inertia_x86_16_runtime_pointer_helper": "PTR_U16"},
        codegen=codegen,
    )
    destination = CVariable(
        SimRegisterVariable(project.arch.registers["bx"][0], 2, name="tmp_0"),
        variable_type=word,
        codegen=codegen,
    )
    read = CAssignment(destination, load, codegen=codegen)
    root = CStatements(
        [CExpressionStatement(probe_call, codegen=codegen), store, read],
        addr=_FUNCTION_ADDR,
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(addr=_FUNCTION_ADDR, statements=root, body=root)
    summaries: dict[int, CallsiteSummary8616] = {}
    if with_summary:
        summaries[id(probe_call)] = CallsiteSummary8616(
            callsite_addr=0x1F66, target_addr=_PROBE_ADDR, return_addr=0x1F6B,
            kind="direct_near", arg_count=0, arg_widths=(), stack_cleanup=0,
            return_register="ax", return_used=False, stack_probe_helper=True,
            helper_return_state="stack_address", helper_return_space="ss",
            helper_return_width=2, helper_return_address_kind="stack",
        )
    codegen._inertia_callsite_summaries = summaries
    return codegen, load, store


@pytest.mark.parametrize("with_summary", [True, False], ids=["after-probe", "no-machine-call"])
def test_macro_load_argument_is_not_rematerialized(with_summary: bool) -> None:
    """The slot a macro loads is not treated as a pushed call argument."""
    codegen, load, store = _probe_then_saved_register_then_macro_load(with_summary=with_summary)
    (slot,) = load.args
    materializer = _CallsiteStackArgsMaterializer8616(codegen.project, codegen)

    materializer.run()

    assert tuple(load.args) == (slot,)
    assert store.lhs is not None
    # A macro has no machine callsite, so no push evidence can describe its argument.
    assert materializer._call_args_need_rematerialization_8616(load) is False
