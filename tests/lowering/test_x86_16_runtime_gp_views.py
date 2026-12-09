from __future__ import annotations

from types import SimpleNamespace

from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimRegisterVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.ir.native_segment_live_out import NATIVE_STACK_GP_OUTPUT_TAG_8616, NativeStackGpOutput8616
from inertia.lowering.gp_register_state import (
    runtime_gp_expression_view_8616,
    runtime_gp_name_for_variable_8616,
    runtime_gp_state_expr_8616,
)
from inertia.lowering.native_stack_gp_outputs import publish_native_stack_gp_outputs_8616
from inertia.lowering.real_mode_linear import (
    _stack_offset_from_expr_8616,
)


def _codegen() -> SimpleNamespace:
    """Return the minimum modern-angr structured-C boundary for these tests."""
    arch = Arch86_16()
    return SimpleNamespace(
        cstyle_null_cmp=False,
        next_ident=lambda name: name,
        next_node_idx=lambda: 0,
        project=SimpleNamespace(arch=arch),
    )


def test_native_stack_output_publishes_the_exact_captured_register() -> None:
    codegen = _codegen()
    arch = codegen.project.arch
    type_ = SimTypeShort(False).with_arch(arch)
    offset, size = arch.registers["cx"]
    capture = c.CVariable(
        SimRegisterVariable(offset, size), vvar_id=20, variable_type=type_, codegen=codegen,
    )
    output = NativeStackGpOutput8616(20, offset, size)
    tags = {NATIVE_STACK_GP_OUTPUT_TAG_8616: output}
    statement = c.CAssignment(capture, c.CConstant(2, type_, codegen=codegen), tags=tags, codegen=codegen)
    root = c.CStatements([statement], codegen=codegen)
    function = SimpleNamespace(addr=0x1000)

    stats = publish_native_stack_gp_outputs_8616(root, function)

    original, publication = root.statements
    assert stats.raw_fact_count == stats.materialized_count == 1
    assert stats.failure_count == 0
    assert original is statement
    assert runtime_gp_name_for_variable_8616(publication.lhs.variable) == "ecx"
    assert tags[NATIVE_STACK_GP_OUTPUT_TAG_8616] is output
    assert publish_native_stack_gp_outputs_8616(root, function).raw_fact_count == 0


def test_native_stack_output_refuses_a_different_structured_definition() -> None:
    codegen = _codegen()
    arch = codegen.project.arch
    type_ = SimTypeShort(False).with_arch(arch)
    offset, size = arch.registers["cx"]
    capture = c.CVariable(
        SimRegisterVariable(offset, size), vvar_id=21, variable_type=type_, codegen=codegen,
    )
    output = NativeStackGpOutput8616(20, offset, size)
    statement = c.CAssignment(
        capture, c.CConstant(2, type_, codegen=codegen),
        tags={NATIVE_STACK_GP_OUTPUT_TAG_8616: output}, codegen=codegen,
    )
    root = c.CStatements([statement], codegen=codegen)

    stats = publish_native_stack_gp_outputs_8616(root, SimpleNamespace(addr=0x1000))

    assert stats.raw_fact_count == stats.failure_count == 1
    assert stats.materialized_count == 0
    assert root.statements == [statement]


def test_runtime_gp_owner_classifies_canonical_bp_projection() -> None:
    """Recognize the typed BP view without symbol or C-text matching."""
    codegen = _codegen()
    expression = runtime_gp_state_expr_8616(
        "bp",
        codegen=codegen,
        function_addr=0x1000,
    )

    view = runtime_gp_expression_view_8616(expression)

    assert view is not None
    assert view.register_name == "bp"
    assert view.parent_name == "ebp"
    assert view.bit_shift == 0
    assert view.width == 2


def test_stack_offset_consumes_typed_runtime_bp_projection() -> None:
    """Treat canonical runtime BP as the zero base of machine-BP storage."""
    codegen = _codegen()
    expression = runtime_gp_state_expr_8616(
        "bp",
        codegen=codegen,
        function_addr=0x1000,
    )

    assert expression is not None
    assert _stack_offset_from_expr_8616(
        expression,
        codegen.project,
        codegen,
    ) == 0
