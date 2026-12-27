"""A decoded comparison needs every address term and the correct signed width."""

from types import SimpleNamespace
from typing import cast

import pytest
from angr.analyses.decompiler.structured_codegen.c import CFunctionCall, CVariable
from angr.sim_type import SimTypePointer, SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.lowering.semantic_cast import CSemanticCast8616
from inertia.lowering.stack_variable_coordinates import record_stack_variable_coordinate_projection_8616
from inertia.postprocess import decompiler_postprocess_jcc as decoder
from inertia.structuring.indexed_word_comparison import (
    IndexedComparisonStats8616,
    materialize_indexed_word_comparison_8616,
)
from tests.structuring.test_x86_16_condition_lowering import _reach_codegen

pytestmark = pytest.mark.decompiler

_PREFIX = "8b 5e fe d1 e3 8b 76 04 8b 46 08 "


def _decode(code: str, *, missing: int | None = None):
    arch = Arch86_16()
    project = SimpleNamespace(arch=arch)
    codegen = cast(SimpleNamespace, _reach_codegen(project))
    codegen._inertia_indexed_word_comparison_8616 = materialize_indexed_word_comparison_8616
    word = SimTypeShort(False).with_arch(arch)
    variables = {}
    for offset, name in ((-2, "counter"), (4, "values"), (8, "threshold")):
        if offset == missing:
            continue
        variable = SimStackVariable(offset, 2, base="bp", name=name)
        view = SimTypePointer(word).with_arch(arch) if offset == 4 else word
        expression = CVariable(variable, variable_type=view, codegen=codegen)
        record_stack_variable_coordinate_projection_8616(
            codegen, variable=variable, cvar=expression, bp_offset=offset, entry_sp_offset=offset - 2, size=2,
        )
        variables[offset] = expression
    ds = CVariable(SimRegisterVariable(arch.registers["ds"][0], 2, name="ds"), variable_type=word, codegen=codegen)
    instructions = tuple(arch.capstone.disasm(bytes.fromhex(code), 0x200a))
    compare, branch = instructions[-2:]
    result = decoder._decode_cmp_operands_guard_8616(
        project, codegen, 0x200a, branch.address, branch.mnemonic, instructions, len(instructions)-1,
        compare, {}, ds, False,
    )
    stats = codegen._inertia_indexed_word_comparisons_8616[branch.address]
    assert stats.producer == compare.address
    assert stats.materialized_count == stats.classified_fact_count == int(result is not None)
    assert stats.failure_count == int(result is None)
    return result, variables, ds


@pytest.mark.parametrize(("opcode", "signed"), [("7f", True), ("77", False)])
def test_indexed_cmp_keeps_the_pointer_counter_and_signedness(opcode, signed):
    """The typed DS read includes both register values and wraps at 16 bits."""
    guard, variables, ds = _decode(_PREFIX + "39 00 " + opcode + " 03")
    assert guard is not None and guard.op == "CmpGT"
    assert isinstance(guard.lhs, CSemanticCast8616)
    assert isinstance(guard.rhs, CSemanticCast8616)
    assert isinstance(guard.lhs.dst_type, SimTypeShort) and isinstance(guard.rhs.dst_type, SimTypeShort)
    assert guard.lhs.dst_type.signed is signed and guard.rhs.dst_type.signed is signed
    assert guard.rhs.expr is variables[8]
    load = guard.lhs.expr
    assert isinstance(load, CFunctionCall) and load.callee_target == "SEG_U16"
    segment, offset = load.args
    assert segment is ds
    assert isinstance(offset, CSemanticCast8616)
    assert isinstance(offset.dst_type, SimTypeShort) and not offset.dst_type.signed
    terms = tuple(_iter_c_nodes_deep_8616(offset))
    assert variables[-2] in terms
    assert any(isinstance(term, CFunctionCall) and term.callee_target == "PTR_U16"
               and term.args == [variables[4]] for term in terms)


@pytest.mark.parametrize(("code", "missing"), [
    ("8b 5e fe d1 e3 8b 46 08 39 00 7f 03", None),  # no SI
    (_PREFIX + "b3 04 39 00 7f 03", None),  # BL changed
    (_PREFIX + "5e 39 00 7f 03", None),  # SI restored
    (_PREFIX + "26 39 00 7f 03", None),  # ES override
    (_PREFIX + "39 02 7f 03", None),  # SS:BP+SI
    (_PREFIX + "39 00 7f 03", 4),  # no storage binding
    (_PREFIX + "39 00 7f 03", -2),
    (_PREFIX + "39 00 7f 03", 8),
])
def test_indexed_cmp_refuses_partial_or_stale_address(code, missing):
    """No base-only memory read may replace a guard with an unknown term."""
    guard, _, _ = _decode(code, missing=missing)
    assert guard is None


def test_indexed_cmp_refuses_dropped_projection():
    with pytest.raises(ValueError, match="0x2015"):
        IndexedComparisonStats8616(0x2015, 0x2017, None, 1, 0)


def test_pointer_named_call_without_projection_evidence_is_still_a_call():
    project = SimpleNamespace(arch=Arch86_16())
    codegen = cast(SimpleNamespace, _reach_codegen(project))
    call = CFunctionCall("PTR_U16", None, [], codegen=codegen)
    run = decoder._JccRewriteRun8616(project, codegen, codegen, codegen.cfunc, project, 0)
    guard = decoder._DecodedCmpGuard8616(call, None, "CmpNE")
    assert run._decoded_guard_contains_real_call_8616(guard)
    assert run._decoded_guard_unbound_call_8616(guard)
