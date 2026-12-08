# cython: language_level=3, infer_types=True
"""Identity and naming of stack and global C variables.

Layer: Types/Lowering.
Responsibility: reuse or materialize the C variable of a stack storage, apply annotation names and
minimum widths, and answer global-update assignment and instruction-address queries.
One compilation unit of the former ``real_mode_linear`` monolith; the facade
``inertia.lowering.real_mode_linear`` re-exports every name.
Consumes alias, widening, and typed facts by translating proven segment:offset
carriers into stack/global lowering inputs.
Do not recover semantics from COD, source, assembly, or rendered C text.
Dynamic boundary: attribute access in this legacy module is limited to angr
structured-C and codegen compatibility objects; avoidable owned-contract
getattr/setattr is cleanup debt and must be removed when touching nearby code.
"""

from __future__ import annotations

import builtins
import contextlib
import operator
import re
from collections.abc import Iterable
from dataclasses import replace

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_variable import SimMemoryVariable, SimStackVariable, SimVariable

from inertia.lowering.structured_tags import copy_structured_tags_8616

from .real_mode_linear_contracts import (
    AngrProjectValue,
    DirectStackMoveExpressionOp8616,
    DirectStackUpdateFact8616,
    DirectStackUpdateOp8616,
    StructuredAstValue,
    StructuredCIntrinsic8616,
    StructuredCodegenValue,
    _boundary_tuple_8616,
)
from .real_mode_linear_expressions import (
    _NO_STACK_PROJECTION_8616,
    _apply_preferred_stack_cvar_name_8616,
    _bind_c_expr_type_to_codegen_arch_8616,
    _bind_type_to_codegen_arch_8616,
    _bp_arg_offset_map_8616,
    _cvar_storage_size_bytes_8616,
    _existing_stack_cvar_size_ok_8616,
    _iter_structured_c_nodes_8616,
    _preferred_stack_object_name_8616,
    _prototype_arg_type_for_bp_offset_8616,
    _prune_unified_stack_vars_at_offset_8616,
    _rebuild_cfunc_prototype_8616,
    _stack_bindings_from_codegen_8616,
    _strip_casts_8616,
    _type_for_access_width_8616,
    _type_size_bytes_8616,
)
from .stack_frame_projection import entry_sp_offset_for_machine_bp_range_8616
from .stack_lowering_from_facts import (
    _canonical_stack_offset_8616,
    _stack_object_name,
    materialize_stack_cvar_at_offset_from_facts_8616,
)
from .stack_value_projection import StackValueProjectionStatus8616
from .stack_variable_binding import StackVariableBinding, stack_binding_inherits_containing_name_8616
from .stack_variable_coordinates import (
    machine_bp_offset_for_stack_variable_8616,
    machine_bp_offset_for_stack_variable_storage_8616,
    publish_selected_stack_cvar_projection_8616,
)


@cython.ccall
def _copy_existing_arg_surface_to_stack_cvar_8616(existing_arg: StructuredAstValue, cvar: StructuredAstValue) -> cython.bint:
    """Preserve stronger existing argument name/type evidence on a promoted body CVariable."""
    existing_type: object
    existing_variable: object
    target: object
    if existing_arg is cvar or not isinstance(cvar, structured_c.CVariable):
        return False
    changed = False
    existing_type = getattr(existing_arg, "variable_type", None)
    if existing_type is not None and operator.ne(getattr(cvar, "variable_type", None), existing_type):
        cvar.variable_type = existing_type
        changed = True
    existing_variable = getattr(existing_arg, "variable", None)
    existing_name = getattr(existing_variable, "name", None) or getattr(existing_arg, "name", None)
    if isinstance(existing_name, str) and existing_name and not _is_generated_stack_cvar_name_8616(existing_name):
        for target in (getattr(cvar, "variable", None), getattr(cvar, "unified_variable", None)):
            if target is None:
                continue
            with contextlib.suppress(Exception):
                if operator.ne(getattr(target, "name", None), existing_name):
                    target.name = existing_name
                    changed = True
    return changed


@cython.ccall
def _ensure_positive_bp_stack_arg_8616(
    codegen: StructuredAstValue, cvar: StructuredAstValue, target_type: StructuredAstValue
) -> None:
    """Register a proven positive-BP stack CVariable without weakening argument evidence."""
    cfunc: object
    existing_arg: object
    prototype_type: object
    variable: object
    variables_in_use: object
    cfunc = getattr(codegen, "cfunc", None)
    variable = getattr(cvar, "variable", None)
    if cfunc is None or not isinstance(variable, SimStackVariable):
        return
    offset = _canonical_stack_offset_8616(
        machine_bp_offset_for_stack_variable_8616(codegen, variable)
    )
    if not isinstance(offset, int) or offset <= 2:
        return
    if getattr(variable, "base", None) != "bp":
        return
    prototype_type = _prototype_arg_type_for_bp_offset_8616(codegen, offset)
    target_width = _type_size_bytes_8616(target_type, default=0)
    effective_type = (
        prototype_type
        if prototype_type is not None
        and _type_size_bytes_8616(prototype_type, default=0) >= target_width
        else target_type
    )
    if operator.ne(getattr(cvar, "variable_type", None), effective_type):
        cvar.variable_type = effective_type
        if prototype_type is not None:
            codegen._inertia_stack_arg_source_prototype_type_materialized_8616 = (
                int(getattr(codegen, "_inertia_stack_arg_source_prototype_type_materialized_8616", 0) or 0) + 1
            )

    arg_by_offset = _bp_arg_offset_map_8616(codegen, cfunc)
    existing_arg = arg_by_offset.get(offset)
    if existing_arg is not None:
        _copy_existing_arg_surface_to_stack_cvar_8616(existing_arg, cvar)
    required_width = max(target_width, variable.size if isinstance(variable.size, int) else 0)
    _ensure_stack_cvar_min_width_8616(codegen, cvar, required_width)
    arg_by_offset[offset] = cvar
    cfunc.arg_list = [arg_by_offset[key] for key in builtins.iter(sorted(arg_by_offset))]

    variables_in_use = getattr(cfunc, "variables_in_use", None)
    if isinstance(variables_in_use, dict):
        variables_in_use[variable] = cvar
    _prune_unified_stack_vars_at_offset_8616(codegen, cfunc, offset)
    _rebuild_cfunc_prototype_8616(codegen, cfunc)


@cython.ccall
def _projected_materialized_owner_8616(
    projected_value: StructuredAstValue,
    owner_projection: StructuredAstValue,
    projected_owner: StructuredAstValue,
    target_type: StructuredAstValue,
    variables_in_use: StructuredAstValue,
    codegen: StructuredAstValue,
) -> StructuredAstValue:
    """Accept the already-materialized owner cvar from the value projection."""
    if projected_owner.variable_type is None:
        projected_owner.variable_type = target_type
    owner_offset = owner_projection.bp_offset
    _apply_preferred_stack_cvar_name_8616(projected_owner, owner_offset, codegen)
    variable = projected_owner.variable
    if isinstance(variables_in_use, dict) and isinstance(variable, SimStackVariable):
        variables_in_use.setdefault(variable, projected_owner)
    _ensure_positive_bp_stack_arg_8616(codegen, projected_owner, target_type)
    return projected_value.expression


@cython.ccall
def _projected_stack_cvar_8616(
    projected_value: object,
    target_type: StructuredAstValue,
    variables_in_use: StructuredAstValue,
    codegen: StructuredAstValue,
) -> StructuredAstValue:
    """Resolve the projection outcome: owner cvar, refusal, or no projection."""
    owner_projection: object
    if projected_value is None:
        return _NO_STACK_PROJECTION_8616
    owner_projection = projected_value.owner
    projected_owner = owner_projection.cvar if owner_projection is not None else None
    if (
        projected_value.materialized
        and owner_projection is not None
        and isinstance(projected_owner, structured_c.CVariable)
    ):
        return _projected_materialized_owner_8616(
            projected_value, owner_projection, projected_owner, target_type, variables_in_use, codegen
        )
    if projected_value.status in {
        StackValueProjectionStatus8616.AMBIGUOUS_OWNER,
        StackValueProjectionStatus8616.OUTSIDE_VALUE,
        StackValueProjectionStatus8616.OWNER_NOT_EXPRESSION,
        StackValueProjectionStatus8616.UNSUPPORTED_WRITE_VIEW,
    }:
        return None
    return _NO_STACK_PROJECTION_8616


@cython.ccall
def _existing_stack_cvar_8616(
    codegen: StructuredAstValue,
    cfunc: StructuredAstValue,
    displacement: cython.longlong,
    requested_size: int | None,
    require_lvalue: cython.bint,
    target_type: StructuredAstValue,
    variables_in_use: StructuredAstValue,
) -> StructuredAstValue:
    """Reuse an existing arg-list or variables_in_use cvar for the displacement."""
    existing: object
    existing = _existing_arg_stack_cvar_8616(
        codegen, cfunc, displacement, requested_size, require_lvalue, target_type, variables_in_use
    )
    if existing is not None:
        return existing
    if isinstance(variables_in_use, dict):
        return _existing_variables_in_use_stack_cvar_8616(
            codegen, displacement, requested_size, require_lvalue, target_type, variables_in_use
        )
    return None


@cython.ccall
def _existing_arg_stack_cvar_8616(
    codegen: StructuredAstValue,
    cfunc: StructuredAstValue,
    displacement: cython.longlong,
    requested_size: int | None,
    require_lvalue: cython.bint,
    target_type: StructuredAstValue,
    variables_in_use: StructuredAstValue,
) -> StructuredAstValue:
    """Reuse an argument-list cvar already bound to the stack displacement."""
    variable: object
    arg: object
    for arg in getattr(cfunc, "arg_list", ()) or ():
        variable = getattr(arg, "variable", None)
        if not (
            isinstance(arg, structured_c.CVariable)
            and isinstance(variable, SimStackVariable)
            and operator.eq(_canonical_stack_offset_8616(
                machine_bp_offset_for_stack_variable_8616(codegen, variable)
            ), displacement)
        ):
            continue
        existing_size = _cvar_storage_size_bytes_8616(arg, variable)
        if not _existing_stack_cvar_size_ok_8616(
            existing_size, requested_size, require_lvalue, displacement
        ):
            continue
        if arg.variable_type is None:
            arg.variable_type = target_type
        _apply_preferred_stack_cvar_name_8616(arg, displacement, codegen)
        if isinstance(variables_in_use, dict):
            variables_in_use.setdefault(variable, arg)
        _ensure_positive_bp_stack_arg_8616(codegen, arg, target_type)
        publish_selected_stack_cvar_projection_8616(
            codegen, arg, bp_offset=displacement, size=variable.size,
            entry_sp_offset=entry_sp_offset_for_machine_bp_range_8616(
                codegen, displacement, variable.size,
            ),
        )
        return arg
    return None


@cython.ccall
def _existing_variables_in_use_stack_cvar_8616(
    codegen: StructuredAstValue,
    displacement: cython.longlong,
    requested_size: int | None,
    require_lvalue: cython.bint,
    target_type: StructuredAstValue,
    variables_in_use: object,
) -> StructuredAstValue:
    """Reuse a variables_in_use cvar whose storage is the stack displacement.

    Storage identity comes from the coordinate owner: a cvar of a recorded native
    anchor denotes the slot its anchor addresses, which is its recorded entry-SP
    origin translated through the frame, not the angr offset read as a
    machine-BP displacement.
    """
    cvar: object
    variable: object
    for variable, cvar in variables_in_use.items():
        if not (
            isinstance(variable, SimStackVariable)
            and operator.eq(_canonical_stack_offset_8616(
                machine_bp_offset_for_stack_variable_storage_8616(codegen, variable)
            ), displacement)
        ):
            continue
        existing_size = _cvar_storage_size_bytes_8616(cvar, variable)
        if not _existing_stack_cvar_size_ok_8616(
            existing_size, requested_size, require_lvalue, displacement
        ):
            continue
        if getattr(cvar, "variable_type", None) is None:
            cvar.variable_type = target_type
        _apply_preferred_stack_cvar_name_8616(cvar, displacement, codegen)
        _ensure_positive_bp_stack_arg_8616(codegen, cvar, target_type)
        publish_selected_stack_cvar_projection_8616(
            codegen, cvar, bp_offset=displacement, size=variable.size,
            entry_sp_offset=entry_sp_offset_for_machine_bp_range_8616(
                codegen, displacement, variable.size,
            ),
        )
        return cvar
    return None


@cython.ccall
def _has_direct_global_update_assignment_8616(root: StructuredAstValue, addr: cython.longlong) -> cython.bint:
    stmt: object
    for stmt in _boundary_tuple_8616(getattr(root, "statements", ()) or ()):
        if not isinstance(stmt, structured_c.CAssignment):
            continue
        lhs = _strip_casts_8616(stmt.lhs)
        variable = getattr(lhs, "variable", None) if isinstance(lhs, structured_c.CVariable) else None
        if isinstance(variable, SimMemoryVariable) and operator.eq(getattr(variable, "addr", None), addr):
            return True
    return False


@cython.ccall
def _global_cvar_identity_8616(cvar: StructuredAstValue) -> object:
    cvar = _strip_casts_8616(cvar)
    if not isinstance(cvar, structured_c.CVariable):
        return None
    variable = cvar.variable
    if not isinstance(variable, SimMemoryVariable):
        return None
    addr = variable.addr
    if not isinstance(addr, int):
        return None
    size = variable.size
    return addr, size if isinstance(size, int) else None


@cython.ccall
def _global_cvar_name_8616(cvar: StructuredAstValue) -> object:
    candidate: object
    cvar = _strip_casts_8616(cvar)
    if not isinstance(cvar, structured_c.CVariable):
        return None
    for candidate in (cvar.name, getattr(cvar.variable, "name", None)):
        if isinstance(candidate, str) and _valid_c_identifier_8616(candidate):
            return candidate
    return None


def _is_generated_global_name_8616(name: object) -> cython.bint:
    if not isinstance(name, str):
        return False
    stripped = name.lstrip("_")
    if not stripped.startswith("g_"):
        return False
    suffix = stripped[2:]
    if not suffix:
        return False
    return all(ch in "0123456789abcdefABCDEF" for ch in iter(suffix))


@cython.ccall
def _preferred_same_addr_global_name_8616(root: StructuredAstValue, addr: cython.longlong, width: cython.longlong, fallback: object) -> object:
    identity: object
    node_size: object
    node: object
    if _valid_c_identifier_8616(fallback) and not _is_generated_global_name_8616(fallback):
        return fallback
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CVariable):
            continue
        identity = _global_cvar_identity_8616(node)
        if identity is None:
            continue
        node_addr, node_size = identity
        if operator.ne((node_addr & 0xFFFF), (addr & 0xFFFF)):
            continue
        if node_size is not None and operator.ne(node_size, width):
            continue
        name = _global_cvar_name_8616(node)
        if isinstance(name, str) and _valid_c_identifier_8616(name) and not _is_generated_global_name_8616(name):
            return name
    return fallback


@cython.ccall
def _rename_generated_same_addr_global_cvars_8616(
    root: StructuredAstValue, addr: cython.longlong, width: cython.longlong, preferred_name: object
) -> cython.longlong:
    identity: object
    node_size: object
    unified: object
    node: object
    if not _valid_c_identifier_8616(preferred_name) or _is_generated_global_name_8616(preferred_name):
        return 0
    renamed = 0
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CVariable):
            continue
        identity = _global_cvar_identity_8616(node)
        if identity is None:
            continue
        node_addr, node_size = identity
        if operator.ne((node_addr & 0xFFFF), (addr & 0xFFFF)):
            continue
        if node_size is not None and operator.ne(node_size, width):
            continue
        current_name = _global_cvar_name_8616(node)
        if current_name == preferred_name or not _is_generated_global_name_8616(current_name):
            continue
        variable = node.variable
        if isinstance(variable, SimMemoryVariable):
            variable.name = preferred_name
        unified = getattr(node, "unified_variable", None)
        if isinstance(unified, SimMemoryVariable):
            unified.name = preferred_name
        renamed += 1
    return renamed


@cython.ccall
def _same_global_cvar_8616(lhs: StructuredAstValue, rhs: StructuredAstValue) -> cython.bint:
    lhs_id: object
    lhs_size: object
    rhs_id: object
    rhs_size: object
    lhs_id = _global_cvar_identity_8616(lhs)
    rhs_id = _global_cvar_identity_8616(rhs)
    if lhs_id is None or rhs_id is None:
        return False
    lhs_addr, lhs_size = lhs_id
    rhs_addr, rhs_size = rhs_id
    if operator.ne((lhs_addr & 0xFFFF), (rhs_addr & 0xFFFF)):
        return False
    return lhs_size is None or rhs_size is None or operator.eq(lhs_size, rhs_size)


@cython.ccall
def _is_same_global_update_assignment_8616(stmt: StructuredAstValue, dst_cvar: StructuredAstValue, delta: cython.longlong) -> cython.bint:
    if not isinstance(stmt, structured_c.CAssignment):
        return False
    if not _same_global_cvar_8616(stmt.lhs, dst_cvar):
        return False
    rhs = _strip_casts_8616(stmt.rhs)
    if not isinstance(rhs, structured_c.CBinaryOp):
        return False
    expected_op = "Add" if delta > 0 else "Sub"
    if operator.ne(rhs.op, expected_op):
        return False
    if not _same_global_cvar_8616(rhs.lhs, dst_cvar):
        return False
    rhs_const = _strip_casts_8616(rhs.rhs)
    return isinstance(rhs_const, structured_c.CConstant) and operator.eq(getattr(rhs_const, "value", None), abs(int(delta)))


def _list_has_global_update_assignment_8616(
    statements: object, dst_cvar: StructuredAstValue, delta: cython.longlong
) -> cython.bint:
    return any(_is_same_global_update_assignment_8616(stmt, dst_cvar, delta) for stmt in iter(statements))


@cython.ccall
def _tree_has_global_update_assignment_8616(root: StructuredAstValue, dst_cvar: StructuredAstValue, delta: cython.longlong) -> cython.bint:
    node: object
    for node in _iter_structured_c_nodes_8616(root):
        if _is_same_global_update_assignment_8616(node, dst_cvar, delta):
            return True
    return False


@cython.ccall
def _tree_has_global_update_assignment_for_insn_8616(
    root: StructuredAstValue, project: AngrProjectValue, dst_cvar: StructuredAstValue, delta: cython.longlong, ins_addr: cython.longlong
) -> cython.bint:
    node: object
    for node in _iter_structured_c_nodes_8616(root):
        if not _node_has_instruction_address_8616(node, project, ins_addr):
            continue
        if _is_same_global_update_assignment_8616(node, dst_cvar, delta):
            return True
    return False


@cython.ccall
def _tree_has_covering_dword_update_assignment_for_insn_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    *,
    addr: cython.longlong,
    delta: cython.longlong,
    ins_addr: cython.longlong,
) -> cython.bint:
    """Find an exact tagged dword update covering one proven low-word update."""
    node: object
    expected_op = "Add" if delta > 0 else "Sub"
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CAssignment):
            continue
        if not _node_has_instruction_address_8616(node, project, ins_addr):
            continue
        lhs_identity = _global_cvar_identity_8616(node.lhs)
        if lhs_identity != (addr & 0xFFFF, 4):
            continue
        rhs = _strip_casts_8616(node.rhs)
        if not isinstance(rhs, structured_c.CBinaryOp) or operator.ne(rhs.op, expected_op):
            continue
        rhs_identity = _global_cvar_identity_8616(_strip_casts_8616(rhs.lhs))
        rhs_delta = _strip_casts_8616(rhs.rhs)
        if (
            rhs_identity == lhs_identity
            and isinstance(rhs_delta, structured_c.CConstant)
            and operator.eq(rhs_delta.value, abs(int(delta)))
        ):
            return True
    return False


@cython.ccall
def _tree_has_untagged_global_update_assignment_8616(
    root: StructuredAstValue, dst_cvar: StructuredAstValue, delta: cython.longlong
) -> cython.bint:
    tags: object
    node: object
    for node in _iter_structured_c_nodes_8616(root):
        tags = copy_structured_tags_8616(getattr(node, "tags", None))
        if tags is not None and isinstance(tags.get("ins_addr"), int):
            continue
        if _is_same_global_update_assignment_8616(node, dst_cvar, delta):
            return True
    return False


@cython.ccall
def _list_has_global_update_assignment_for_insn_8616(
    statements: object,
    project: AngrProjectValue,
    dst_cvar: StructuredAstValue,
    delta: cython.longlong,
    ins_addr: cython.longlong,
) -> cython.bint:
    stmt: object
    for stmt in statements:
        if not _node_has_instruction_address_8616(stmt, project, ins_addr):
            continue
        if _is_same_global_update_assignment_8616(stmt, dst_cvar, delta):
            return True
    return False


@cython.ccall
def _candidate_ins_addrs_8616(project: AngrProjectValue, ins_addr: cython.longlong) -> frozenset[cython.longlong]:
    delta: object
    candidates = {ins_addr}
    delta = getattr(project, "_inertia_original_linear_delta", None)
    if isinstance(delta, int) and delta:
        candidates.add(ins_addr + delta)
        candidates.add(ins_addr - delta)
    return frozenset(candidates)


def _node_has_instruction_address_8616(node: StructuredAstValue, project: AngrProjectValue, ins_addr: cython.longlong) -> cython.bint:
    """Return whether a C node carries the instruction's current or relocated origin tag."""
    tags: object
    try:
        tags = copy_structured_tags_8616(node.tags)
    except AttributeError:
        return False
    if tags is None:
        return False
    candidate_addrs = _candidate_ins_addrs_8616(project, ins_addr)
    return any(
        isinstance(tagged_addr, int) and tagged_addr in candidate_addrs
        for tagged_addr in iter((
            tags.get("ins_addr"),
            tags.get("inertia_relocated_from_ins_addr"),
        ))
    )


def _valid_c_identifier_8616(name: StructuredAstValue) -> cython.bint:
    if not isinstance(name, str) or not name:
        return False
    first = name[0]
    if not (first == "_" or first.isalpha()):
        return False
    return all(ch == "_" or ch.isalnum() for ch in iter(name))


@cython.ccall
def _ensure_stack_cvar_has_identifier_8616(
    codegen: StructuredCodegenValue, cvar: StructuredAstValue, offset: cython.longlong
) -> None:
    """Ensure a concrete angr stack CVariable has a valid owned identifier."""
    if not isinstance(cvar, structured_c.CVariable):
        return
    variable = cvar.variable
    if not isinstance(variable, SimStackVariable):
        return
    current_name = variable.name
    if _valid_c_identifier_8616(current_name):
        return
    preferred_name = _preferred_stack_object_name_8616(
        offset,
        codegen=codegen,
        byte_size=variable.size,
        known_bindings=_stack_bindings_from_codegen_8616(codegen),
    )
    if not _valid_c_identifier_8616(preferred_name):
        return
    # CVariable.name is read-only and derives from these backing variables.
    variable.name = preferred_name
    unified = cvar.unified_variable
    if isinstance(unified, SimStackVariable):
        unified.name = preferred_name


@cython.ccall
def _is_generated_stack_cvar_name_8616(name: StructuredAstValue) -> cython.bint:
    if not isinstance(name, str) or not name:
        return True
    return bool(re.fullmatch(r"(?:local|arg|stack|s)_[0-9a-fA-F]+", name))


def _apply_annotation_name_to_stack_cvar_8616(
    codegen: StructuredAstValue,
    cvar: StructuredAstValue,
    variable_hint: StructuredAstValue | None,
    known_bindings: StructuredAstValue,
) -> cython.bint:
    """Reconcile one stack cvar's name against proven storage identity."""
    if not isinstance(cvar, structured_c.CVariable):
        return False
    variable = cvar.variable
    if not isinstance(variable, SimStackVariable):
        variable = variable_hint
    if not isinstance(variable, SimStackVariable) or variable.base != "bp":
        return False
    offset = _canonical_stack_offset_8616(
        machine_bp_offset_for_stack_variable_8616(codegen, variable)
    )
    if not isinstance(offset, int):
        return False
    preferred_name = _preferred_stack_object_name_8616(
        offset,
        codegen=codegen,
        byte_size=variable.size,
        known_bindings=known_bindings,
    )
    if not _valid_c_identifier_8616(preferred_name):
        return False
    default_name = _stack_object_name(offset, codegen=codegen)
    unified = cvar.unified_variable
    current_names = (
        variable.name,
        cvar.name,
        unified.name if isinstance(unified, SimVariable) else None,
    )
    binding = StackVariableBinding(
        bp_offset=offset,
        size=variable.size,
        var_name=variable.name,
    )
    inherited_container_name = any(
        stack_binding_inherits_containing_name_8616(
            binding,
            current_name=name,
            known_bindings=known_bindings,
        )
        and _valid_c_identifier_8616(name)
        and not _is_generated_stack_cvar_name_8616(name)
        for name in iter(current_names)
    )
    has_owned_name = any(
        _valid_c_identifier_8616(name) and not _is_generated_stack_cvar_name_8616(name) for name in iter(current_names)
    )
    if has_owned_name and not inherited_container_name:
        return False
    if preferred_name == default_name and not inherited_container_name:
        return False
    before = current_names
    if operator.ne(variable.name, preferred_name):
        variable.name = preferred_name
    if isinstance(unified, SimVariable) and operator.ne(unified.name, preferred_name):
        unified.name = preferred_name
    after = (
        variable.name,
        cvar.name,
        unified.name if isinstance(unified, SimVariable) else None,
    )
    return after != before


@cython.ccall
def _apply_annotation_names_to_existing_stack_cvars_8616(codegen: StructuredAstValue) -> cython.bint:
    """Reconcile inert metadata names with proven stack storage identities."""
    root: object
    cvar: object
    node: object
    variable: object
    cfunc = codegen.cfunc
    changed = False
    seen: set[cython.longlong] = set()
    known_bindings = _stack_bindings_from_codegen_8616(codegen)

    try:
        variables_in_use = cfunc.variables_in_use
    except AttributeError:
        # Dynamic angr/codegen boundary: partial codegen surfaces have no
        # variable-manager bindings to reconcile.
        variables_in_use = None
    if isinstance(variables_in_use, dict):
        for variable, cvar in tuple(variables_in_use.items()):
            if id(cvar) in seen:
                continue
            seen.add(id(cvar))
            if _apply_annotation_name_to_stack_cvar_8616(codegen, cvar, variable, known_bindings):
                changed = True
    root = cfunc.statements
    if root is not None:
        for node in _iter_structured_c_nodes_8616(root):
            if not isinstance(node, structured_c.CVariable) or id(node) in seen:
                continue
            seen.add(id(node))
            if _apply_annotation_name_to_stack_cvar_8616(codegen, node, None, known_bindings):
                changed = True
    return changed


@cython.ccall
def _stack_cvar_size_matches_8616(node_size: object, target_size: object) -> cython.bint:
    """Check size compatibility for stack-cvar usage counting."""
    return (
        target_size is None
        or node_size is None
        or operator.eq(node_size, target_size)
        or (isinstance(node_size, int) and isinstance(target_size, int) and node_size >= target_size)
    )


@cython.ccall
def _stack_variable_min_width_ok_8616(
    codegen: StructuredAstValue,
    cvar: StructuredAstValue,
    variable: StructuredAstValue,
    offset: StructuredAstValue,
    width: cython.longlong,
) -> cython.bint:
    """Fix the backing SimStackVariable size and prototype type; True when done."""
    prototype_type: object
    size = variable.size
    if not isinstance(size, int) or size < width:
        with contextlib.suppress(Exception):
            variable.size = width
    prototype_type = _prototype_arg_type_for_bp_offset_8616(codegen, offset) if isinstance(offset, int) else None
    if prototype_type is None or _type_size_bytes_8616(prototype_type, default=0) < width:
        return False
    bound_type = _bind_type_to_codegen_arch_8616(codegen, prototype_type)
    if operator.ne(getattr(cvar, "variable_type", None), bound_type):
        cvar.variable_type = bound_type
    return True


@cython.ccall
def _prune_bp_alias_keys_8616(
    codegen: StructuredAstValue,
    mapping: StructuredAstValue,
    keep_variable: StructuredAstValue,
    offset: StructuredAstValue,
) -> None:
    """Remove stale same-offset BP stack variables from a cvar mapping."""
    existing: object
    if not isinstance(mapping, dict) or not isinstance(offset, int):
        return
    for existing in tuple(mapping):
        if existing is keep_variable or not isinstance(existing, SimStackVariable):
            continue
        if getattr(existing, "base", None) != "bp":
            continue
        if operator.eq(_canonical_stack_offset_8616(machine_bp_offset_for_stack_variable_8616(codegen, existing)), offset):
            del mapping[existing]


@cython.ccall
def _ensure_stack_cvar_min_width_8616(codegen: StructuredAstValue, cvar: StructuredAstValue, width: cython.longlong) -> None:
    """Ensure a stack C variable is wide enough for a materialized fact."""
    cfunc: object
    unified: object
    variable: object
    variables_in_use: object
    if not isinstance(cvar, structured_c.CVariable) or width <= 0:
        return
    variable = getattr(cvar, "variable", None)
    offset = (
        _canonical_stack_offset_8616(
            machine_bp_offset_for_stack_variable_8616(codegen, variable)
        )
        if isinstance(variable, SimStackVariable)
        else None
    )
    if isinstance(variable, SimStackVariable) and _stack_variable_min_width_ok_8616(
        codegen, cvar, variable, offset, width
    ):
        return
    current_width = _type_size_bytes_8616(getattr(cvar, "variable_type", None), default=0)
    if current_width < width:
        cvar.variable_type = _bind_type_to_codegen_arch_8616(codegen, _type_for_access_width_8616(width))
    cfunc = getattr(codegen, "cfunc", None)
    variables_in_use = getattr(cfunc, "variables_in_use", None)
    _prune_bp_alias_keys_8616(codegen, variables_in_use, variable, offset)
    if isinstance(variables_in_use, dict) and isinstance(offset, int) and isinstance(variable, SimStackVariable):
        variables_in_use[variable] = cvar
    unified = getattr(cfunc, "unified_local_vars", None)
    _prune_bp_alias_keys_8616(codegen, unified, variable, offset)
    if isinstance(unified, dict) and isinstance(offset, int) and isinstance(variable, SimStackVariable):
        unified[variable] = {(cvar, getattr(cvar, "variable_type", None))}


@cython.ccall
def _materialize_stack_update_cvar_8616(
    codegen: StructuredAstValue, offset: cython.longlong, width: cython.longlong
) -> StructuredAstValue | None:
    """Materialize a stack cvar from facts when no live candidate exists."""
    entry_sp_offset = entry_sp_offset_for_machine_bp_range_8616(
        codegen,
        offset,
        width,
    )
    if isinstance(entry_sp_offset, int):
        materialized = materialize_stack_cvar_at_offset_from_facts_8616(
            codegen,
            entry_sp_offset,
            width,
            machine_bp_offset=offset,
            preferred_name=_preferred_stack_object_name_8616(
                offset,
                codegen=codegen,
                byte_size=width,
            ),
        )
        if isinstance(materialized, structured_c.CVariable):
            _ensure_stack_cvar_has_identifier_8616(codegen, materialized, offset)
            _ensure_stack_cvar_min_width_8616(codegen, materialized, width)
            return materialized
    return None


@cython.ccall
def _direct_stack_update_op_name_8616(operation: DirectStackUpdateOp8616, delta: cython.longlong) -> object:
    """Map one typed direct-stack operation to its structured-C binary operator."""
    if operation is DirectStackUpdateOp8616.OR:
        return "Or"
    if operation is DirectStackUpdateOp8616.SHIFT_LEFT:
        return "Shl"
    if operation is DirectStackUpdateOp8616.SHIFT_RIGHT:
        return "Shr"
    return "Add" if delta > 0 else "Sub"


@cython.ccall
def _direct_stack_update_assignment_8616(
    codegen: StructuredCodegenValue,
    cvar: StructuredAstValue,
    width: cython.longlong,
    delta: cython.longlong,
    tags: StructuredAstValue = None,
    source_expr: StructuredAstValue = None,
    operation: DirectStackUpdateOp8616 = DirectStackUpdateOp8616.ARITHMETIC,
) -> StructuredAstValue:
    target_type = _bind_type_to_codegen_arch_8616(codegen, _type_for_access_width_8616(width))
    _bind_c_expr_type_to_codegen_arch_8616(codegen, cvar)
    _bind_c_expr_type_to_codegen_arch_8616(codegen, source_expr)
    if source_expr is None:
        source_expr = structured_c.CConstant(abs(int(delta)), target_type, codegen=codegen)
    op_name = _direct_stack_update_op_name_8616(operation, delta)
    rhs = structured_c.CBinaryOp(
        op_name,
        cvar,
        source_expr,
        codegen=codegen,
        tags=tags,
    )
    return structured_c.CAssignment(cvar, rhs, codegen=codegen, tags=tags)


def _rendered_stack_update_assignment_ids_8616(
    nodes: Iterable[StructuredAstValue],
) -> frozenset[cython.longlong]:
    """Index updates occupying structured-C positions rendered as code."""
    assignment: object
    attr: object
    owner: object
    rendered_ids: set[cython.longlong] = set()
    for owner in nodes:
        if isinstance(owner, structured_c.CStatements):
            rendered_ids.update(id(statement) for statement in builtins.iter(tuple(owner.statements or ())))
            continue
        if not isinstance(owner, structured_c.CForLoop):
            continue
        # Third-party angr versions expose this field as either name.
        for attr in ("iterator", "iteration"):
            assignment = getattr(owner, attr, None)
            if assignment is not None:
                rendered_ids.add(id(assignment))
    return frozenset(rendered_ids)


@cython.ccall
def _same_direct_stack_update_semantics_8616(
    lhs: DirectStackUpdateFact8616,
    rhs: DirectStackUpdateFact8616,
) -> cython.bint:
    """Compare direct stack-update facts while excluding instruction identity."""
    return operator.eq(replace(lhs, ins_addr=rhs.ins_addr), rhs)


@cython.ccall
def _function_call_name_8616(expr: StructuredAstValue) -> object:
    callee_func: object
    candidate: object
    expr = _strip_casts_8616(expr)
    if not isinstance(expr, structured_c.CFunctionCall):
        return None
    callee_func = expr.callee_func
    for candidate in (expr.callee_target, callee_func.name if callee_func is not None else None):
        if isinstance(candidate, str) and candidate:
            return candidate.lstrip("_")
    return None


@cython.ccall
def _function_call_target_addr_8616(expr: StructuredAstValue) -> int | None:
    """Return a binary target address from one structured call expression."""
    callee_addr: object
    expr = _strip_casts_8616(expr)
    if not isinstance(expr, structured_c.CFunctionCall):
        return None
    if isinstance(expr.callee_target, int):
        return expr.callee_target
    if isinstance(expr.callee_target, structured_c.CConstant):
        target_value = expr.callee_target.value
        if isinstance(target_value, int):
            return target_value
    if expr.callee_func is None:
        return None
    # Dynamic angr Function boundary.
    callee_addr = getattr(expr.callee_func, "addr", None)
    return callee_addr if isinstance(callee_addr, int) else None


@cython.ccall
def _function_call_target_matches_8616(
    expr: StructuredAstValue,
    project: StructuredAstValue,
    expected_target: int | None,
) -> cython.bint:
    """Match original and exact-slice addresses for one binary call target."""
    original_delta: object
    if not isinstance(expected_target, int):
        return False
    observed_target = _function_call_target_addr_8616(expr)
    if not isinstance(observed_target, int):
        return False
    expected_variants = {expected_target}
    # Dynamic exact-slice project extension boundary.
    original_delta = getattr(project, "_inertia_original_linear_delta", None)
    if isinstance(original_delta, int) and original_delta:
        expected_variants.update(
            {
                expected_target - original_delta,
                expected_target + original_delta,
            }
        )
    return observed_target in expected_variants


def _expr_contains_function_call_8616(expr: StructuredAstValue) -> cython.bint:
    """Return whether a structured-C expression contains a function call."""
    return any(isinstance(node, structured_c.CFunctionCall) for node in builtins.iter(_iter_structured_c_nodes_8616(expr)))


@cython.ccall
def _structured_c_intrinsic_8616(expr: StructuredAstValue) -> StructuredCIntrinsic8616 | None:
    name: object
    candidate: object
    expr = _strip_casts_8616(expr)
    if not isinstance(expr, structured_c.CFunctionCall):
        return None
    candidates = (
        getattr(expr, "callee_target", None),
        getattr(expr, "callee", None),
        getattr(getattr(expr, "callee_func", None), "name", None),
    )
    for candidate in candidates:
        name = getattr(candidate, "name", candidate)
        if not isinstance(name, str) or not name:
            continue
        normalized = name.rsplit(".", 1)[-1].lstrip("_")
        if operator.eq(normalized, StructuredCIntrinsic8616.INSERT.value):
            return StructuredCIntrinsic8616.INSERT
    return None


def _expr_has_structured_c_intrinsic_8616(expr: StructuredAstValue, intrinsic: StructuredCIntrinsic8616) -> cython.bint:
    return any(_structured_c_intrinsic_8616(node) is intrinsic for node in builtins.iter(_iter_structured_c_nodes_8616(expr)))


def _expr_has_binary_op_8616(expr: StructuredAstValue, op: DirectStackMoveExpressionOp8616) -> cython.bint:
    return any(
        isinstance(node, structured_c.CBinaryOp) and operator.eq(node.op, op.value)
        for node in builtins.iter(_iter_structured_c_nodes_8616(expr))
    )


@cython.ccall
def _rhs_is_signed_idiv_remainder_artifact_8616(rhs: StructuredAstValue) -> cython.bint:
    return _expr_has_binary_op_8616(rhs, DirectStackMoveExpressionOp8616.MOD) and _expr_has_structured_c_intrinsic_8616(
        rhs,
        StructuredCIntrinsic8616.INSERT,
    )
