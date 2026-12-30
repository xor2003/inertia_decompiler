# cython: language_level=3, infer_types=True
"""Project a live register through a single represented C storage identity.

Layer: Structuring.
Responsibility: inventory tagged C writes, cross-check identity temporaries and
request an all-path Alias proof before reading an existing register carrier.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from angr.analyses.decompiler.structured_codegen.c import CBinaryOp, CVariable
from angr.sim_variable import SimMemoryVariable, SimRegisterVariable

from inertia.alias.condition_register_definition import (
    LogicalRegisterIdentity8616,
    logical_register_identity_8616,
    resolve_condition_register_storage_8616,
)
from inertia.alias.register_reaching_source import RegisterReachingSourceVerdict8616
from inertia.ir.condition_ir import ConditionIR
from inertia.lowering.gp_register_state import runtime_gp_name_for_variable_8616, runtime_gp_state_expr_8616

from .condition_effective_address import folded_effective_offset_8616
from .condition_entry_copy import loop_entry_copy_write_8616
from .condition_register_capture import captured_condition_word_8616
from .condition_register_expression import condition_register_inventory_8616

if TYPE_CHECKING:
    from .condition_lowering import SameBlockRegisterAssignment8616, SameBlockRegisterAssignmentIndex8616


@dataclass(frozen=True)
class RegisterStorageCarrier8616:
    """One C storage identity assigned by every represented write of a register lane."""

    variable: SimMemoryVariable | SimRegisterVariable
    runtime_name: str | None
    variable_type: object


def _carrier_8616(
    assignment: SameBlockRegisterAssignment8616, size: int,
) -> tuple[object, RegisterStorageCarrier8616] | None:
    """Require either a runtime GP state variable or an exact-width mutable local."""
    lhs = assignment.lhs
    if not isinstance(lhs, CVariable):
        return None
    variable = lhs.variable
    parent = runtime_gp_name_for_variable_8616(variable)
    if isinstance(parent, str) and isinstance(variable, SimMemoryVariable) and assignment.use_stored_value:
        key: object = (parent, variable.addr, variable.size, variable.region)
    elif isinstance(variable, SimRegisterVariable) and not assignment.use_stored_value and assignment.register_size == size:
        key = variable
        parent = None
    else:
        return None
    return key, RegisterStorageCarrier8616(variable, parent, lhs.variable_type)


def _represents_identity_8616(
    witness: SameBlockRegisterAssignment8616, identity: LogicalRegisterIdentity8616, carrier: RegisterStorageCarrier8616,
) -> bool:
    """Both operands must read the same live local, even if the result gets a new temporary."""
    if witness.register_size != 2 or witness.use_stored_value or not isinstance(carrier.variable, SimRegisterVariable):
        return False
    op = "Or" if identity is LogicalRegisterIdentity8616.OR else "And"
    rhs = witness.rhs
    return (
        isinstance(rhs, CBinaryOp) and rhs.op == op
        and isinstance(rhs.lhs, CVariable) and rhs.lhs.variable == carrier.variable
        and isinstance(rhs.rhs, CVariable) and rhs.rhs.variable == carrier.variable
    )


def _storage_write_census_8616(
    index: SameBlockRegisterAssignmentIndex8616, offset: int, size: int, bind: int,
    consumption: int, identity: LogicalRegisterIdentity8616 | None,
) -> tuple[RegisterStorageCarrier8616, frozenset[int]] | None:
    """Inventory definitions separately from the logical producer reading the current value."""
    writes: set[int] = set()
    carriers: dict[object, RegisterStorageCarrier8616] = {}
    witness = None
    for _block, assignments in index.assignments_by_block:
        for assignment in assignments:
            if assignment.register_offset != offset or assignment.register_size < size:
                continue
            address = assignment.instruction_addr
            if address == bind and identity is not None:
                if witness is not None:
                    return None
                witness = assignment
                continue
            candidate = _carrier_8616(assignment, size)
            if candidate is None:
                continue
            if address in writes or bind < address < consumption:
                return None
            key, storage = candidate
            carriers.setdefault(key, storage)
            writes.add(address)
    if len(carriers) != 1:
        return None
    carrier = next(iter(carriers.values()))
    if identity is not None and (witness is None or not _represents_identity_8616(witness, identity, carrier)):
        return None
    return carrier, frozenset(writes)


def _storage_view_8616(
    carrier: RegisterStorageCarrier8616, function_addr: int, register: str, codegen: object,
) -> object | None:
    """Return the existing local or the canonical GP view in the same function region."""
    variable = carrier.variable
    if isinstance(variable, SimRegisterVariable):
        return CVariable(variable, variable_type=carrier.variable_type, codegen=codegen)
    if variable.region != function_addr or carrier.runtime_name is None:
        return None
    parent = runtime_gp_state_expr_8616(carrier.runtime_name, codegen=codegen, function_addr=function_addr)
    if not isinstance(parent, CVariable) or not isinstance(parent.variable, SimMemoryVariable):
        return None
    canonical = parent.variable
    if (canonical.addr, canonical.size, canonical.region) != (variable.addr, variable.size, variable.region):
        return None
    return runtime_gp_state_expr_8616(register, codegen=codegen, function_addr=function_addr)


def materialized_register_storage_8616(
    index: SameBlockRegisterAssignmentIndex8616, register: str, offset: int, size: int,
    condition: ConditionIR, bind: int, project: object, codegen: object,
) -> object | None:
    """Read retained register state only after Alias proves all-path write coverage."""
    consumption = condition.src_insn
    if not isinstance(consumption, int):
        return None
    identity = logical_register_identity_8616(condition, register, size, bind)
    census = _storage_write_census_8616(index, offset, size, bind, consumption, identity)
    inventory = condition_register_inventory_8616(project, codegen)
    if inventory is None:
        return None
    if census is None:
        return folded_effective_offset_8616(codegen, inventory, condition, register, size, bind)
    carrier, writes = census
    entry_write = loop_entry_copy_write_8616(codegen, inventory, carrier.variable, register, size, condition.block_addr)
    if entry_write is not None:
        writes = writes | {entry_write}
    proof = resolve_condition_register_storage_8616(
        inventory, instruction_addr=bind, consumption_addr=consumption,
        register=register, size=size, materialized_writes=writes, identity=identity,
        storage_project=project if carrier.runtime_name is not None else None,
    )
    if proof.verdict is not RegisterReachingSourceVerdict8616.PROVEN:
        return None
    live = _storage_view_8616(carrier, inventory.function_addr, register, codegen)
    if live is not None and size == 2 and identity is None and carrier.runtime_name is not None:
        parent = runtime_gp_state_expr_8616(carrier.runtime_name, codegen=codegen, function_addr=inventory.function_addr)
        # Dynamic angr codegen boundary: partial projections may lack a function tree.
        function = getattr(codegen, "cfunc", None)
        if function is not None:
            snapshot = captured_condition_word_8616(
                function.statements, parent, inventory, project, register, bind, consumption, writes,
            )
            if snapshot is not None:
                return snapshot
    return live
