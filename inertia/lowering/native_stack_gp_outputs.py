"""Publish stack-backed GP effects retained by native return observation.

Layer: Types/Lowering.
Responsibility: bind typed output obligations to exact structured definitions
and write their value to the coherent architectural register lane.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from angr.analyses.decompiler.structured_codegen import c
from angr.sim_variable import SimRegisterVariable

from inertia.ir.native_segment_live_out import NATIVE_STACK_GP_OUTPUT_TAG_8616, NativeStackGpOutput8616
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.lowering.gp_register_state import runtime_gp_state_assignment_8616


@dataclass(frozen=True)
class NativeStackGpLoweringStats8616:
    """Closed census of return-observed native stack register definitions."""

    raw_fact_count: int
    normalized_fact_count: int
    classified_fact_count: int
    materialized_count: int
    failure_count: int


class NativeStackGpFunction8616(Protocol):
    """The owning address carried by an angr structured function."""

    addr: int


def _publication_8616(
    statement: c.CAssignment, output: NativeStackGpOutput8616, function_addr: int,
) -> c.CAssignment | None:
    """Prove the exact surviving register variable and its lane width."""
    lhs = statement.lhs
    if not isinstance(lhs, c.CVariable) or not isinstance(lhs.variable, SimRegisterVariable):
        return None
    if (lhs.vvar_id, lhs.variable.reg, lhs.variable.size) != (
        output.variable_id, output.register_offset, output.size,
    ):
        return None
    arch = statement.codegen.project.arch
    register_name = arch.translate_register_name(output.register_offset, output.size)
    if arch.registers.get(register_name) != (output.register_offset, output.size):
        return None
    return runtime_gp_state_assignment_8616(
        register_name, lhs, codegen=statement.codegen, function_addr=function_addr,
    )


def publish_native_stack_gp_outputs_8616(
    root: object, function: NativeStackGpFunction8616,
) -> NativeStackGpLoweringStats8616:
    """Publish each exact output adjacent to its original value assignment."""
    raw = 0
    materialized = 0
    blocks = {
        id(node): node for node in (root, *_iter_c_nodes_deep_8616(root))
        if isinstance(node, c.CStatements)
    }
    for block in blocks.values():
        rewritten: list[object] = []
        for statement in block.statements:
            rewritten.append(statement)
            if not isinstance(statement, c.CAssignment):
                continue
            output = statement.tags.get(NATIVE_STACK_GP_OUTPUT_TAG_8616)
            if not isinstance(output, NativeStackGpOutput8616):
                continue
            raw += 1
            publication = _publication_8616(statement, output, function.addr)
            if publication is None:
                continue
            # Structured codegen can share the source AIL tag dictionary.
            statement.tags = {key: value for key, value in statement.tags.items()
                              if key != NATIVE_STACK_GP_OUTPUT_TAG_8616}
            rewritten.append(publication)
            materialized += 1
        if len(rewritten) != len(block.statements):
            block.statements = rewritten
    return NativeStackGpLoweringStats8616(
        raw, materialized, materialized, materialized, raw - materialized,
    )
