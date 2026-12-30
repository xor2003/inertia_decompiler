"""Exercise reference conversions at the final stack-input rendering boundary."""

from itertools import count
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import PointerDisposition, SimTypeChar, SimTypePointer, SimTypeShort
from angr.sim_variable import SimStackVariable, SimTemporaryVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.call_stack_input_contracts import CALL_STACK_INPUT_BINDING_TAG_8616
from inertia.lowering.call_stack_input_render import replay_call_input_reference_pointees_8616
from inertia.lowering.semantic_cast import CSemanticCast8616


@pytest.mark.parametrize("case", ["byte", "word", "width", "signed", "qualified", "offset", "direction", "label", "ptr_const"])
def test_replay_compares_declared_pointer_views(case: str) -> None:
    """Only a genuine conversion needs a new semantic node in the argument."""
    arch = Arch86_16()
    codegen = SimpleNamespace(project=SimpleNamespace(arch=arch), next_node_idx=count().__next__, next_ident=str)
    declared = SimTypeShort(False) if case == "word" else SimTypeChar(False)
    if case in {"word", "width"}:
        expected = SimTypeShort(False)
    else:
        expected = SimTypeChar(case == "signed", qualifier=["const"] if case == "qualified" else None)
    target = SimTypePointer(
        expected, offset=2 if case == "offset" else 0,
        disposition=PointerDisposition.OUT if case == "direction" else PointerDisposition.UNKNOWN,
        label="alias" if case == "label" else None, qualifier=["const"] if case == "ptr_const" else None,
    ).with_arch(arch)
    local = c.CVariable(SimStackVariable(-4, 2, base="bp"), variable_type=declared, codegen=codegen)
    reference = c.CUnaryOp("Reference", local, codegen=codegen)
    temporary = c.CVariable(SimTemporaryVariable(5, 2), variable_type=target, codegen=codegen)
    assignment = c.CAssignment(temporary, reference, codegen=codegen)
    wrapper = c.CMultiStatementExpression(
        c.CStatements([assignment], codegen=codegen), temporary, codegen=codegen,
        tags={CALL_STACK_INPUT_BINDING_TAG_8616: ()},
    )
    manager = SimpleNamespace(get_variable_type=lambda variable: declared)
    codegen.cfunc = SimpleNamespace(statements=wrapper, variable_manager=manager)
    stats = replay_call_input_reference_pointees_8616(codegen)
    assert (stats.raw_fact_count, stats.normalized_fact_count, stats.failure_count) == (1, 1, 0)
    if case in {"byte", "word"}:
        assert assignment.rhs is reference
        assert (stats.classified_fact_count, stats.materialized_count) == (0, 0)
    else:
        assert isinstance(assignment.rhs, CSemanticCast8616)
        assert assignment.rhs.expr is reference
        assert assignment.rhs.dst_type is target
        assert (stats.classified_fact_count, stats.materialized_count) == (1, 1)
    assert not replay_call_input_reference_pointees_8616(codegen).changed
