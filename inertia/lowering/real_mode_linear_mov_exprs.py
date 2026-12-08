# cython: language_level=3, infer_types=True
"""Source and destination C expressions of direct stack moves.

Layer: Types/Lowering.
Responsibility: resolve the C variable of a direct stack update and build its source expression
(immediate, stack slot, global, segmented memory, call return, signed idiv remainder).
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

import contextlib
import operator
import re
from dataclasses import field
from typing import cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import (
    SimStruct,
    SimTypeChar,
    SimTypeFixedSizeArray,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLong,
    SimTypePointer,
    SimTypeShort,
)
from angr.sim_variable import SimMemoryVariable, SimRegisterVariable, SimStackVariable

from .binary_callback_targets import BinaryCallbackTargetStatus8616, prove_binary_near_callback_target_8616
from .call_addressed_frame_objects import frame_object_fact_for_range_8616, stack_range_inside_frame_object_8616
from .function_pointer_parameters import _function_pointer_type_8616
from .global_declarations import ctype_for_global_width_8616, record_scalar_global_declaration_spec_8616
from .instruction_bp_stack_access import InstructionBpStackAccess8616
from .real_mode_linear_contracts import (
    AngrProjectValue,
    DirectStackFunctionTarget8616,
    DirectStackFunctionTargetEvidence8616,
    DirectStackMoveExpressionOp8616,
    DirectStackMoveFact8616,
    DirectStackMoveSourceKind8616,
    DirectStackUpdateFact8616,
    DirectStackUpdateOp8616,
    DirectStackUpdateSourceKind8616,
    RealModeLinearStackAccess8616,
    StructuredAstValue,
    StructuredCodegenValue,
    _boundary_tuple_8616,
    _direct_global_update_name_8616,
)
from .real_mode_linear_expressions import (
    _NO_STACK_PROJECTION_8616,
    _apply_preferred_stack_cvar_name_8616,
    _bind_c_expr_type_to_codegen_arch_8616,
    _bind_type_to_codegen_arch_8616,
    _cvar_has_array_type_8616,
    _iter_structured_c_nodes_8616,
    _preferred_stack_object_name_8616,
    _prototype_arg_type_for_bp_offset_8616,
    _stack_bindings_from_codegen_8616,
    _strip_casts_8616,
    _type_for_access_width_8616,
)
from .real_mode_linear_low_half import (
    _resolve_existing_direct_stack_owner_cvar_8616,
    _stack_update_cvar_candidates_from_ast_8616,
    _stack_update_cvar_candidates_from_registry_8616,
)
from .real_mode_linear_mov_evidence import (
    _callee_name_for_direct_stack_move_8616,
    _direct_stack_function_target_8616,
    _direct_stack_move_call_target_candidates_8616,
)
from .real_mode_linear_stack_cvars import (
    _ensure_positive_bp_stack_arg_8616,
    _ensure_stack_cvar_has_identifier_8616,
    _ensure_stack_cvar_min_width_8616,
    _existing_stack_cvar_8616,
    _function_call_name_8616,
    _materialize_stack_update_cvar_8616,
    _node_has_instruction_address_8616,
    _projected_stack_cvar_8616,
)
from .real_mode_linear_stack_offsets import _positive_bp_stack_access_has_arg_evidence_8616
from .register_variable_identity import register_cvar_name_8616 as _cvar_register_name_8616
from .semantic_cast import CSemanticCast8616
from .stack_aggregate_objects import StackAggregateObjectFact8616
from .stack_frame_projection import entry_sp_offset_for_machine_bp_range_8616
from .stack_lowering_from_facts import _canonical_stack_offset_8616, materialize_stack_cvar_at_offset_from_facts_8616
from .stack_value_projection import StackValueOwnerHint8616, aggregate_member_lvalue_8616, declared_aggregate_type_8616
from .stack_value_projection import project_stack_value_range_8616 as project_stack_value_range_8616
from .stack_variable_coordinates import (
    publish_selected_stack_cvar_projection_8616,
    stack_cvar_for_machine_bp_range_8616,
)


@cython.ccall
def _entry_sp_fallback_cvar_8616(
    codegen: StructuredAstValue,
    displacement: cython.longlong,
    storage_size: cython.longlong,
    instruction_access: object,
    target_type: StructuredAstValue,
) -> StructuredAstValue:
    """Materialize from instruction evidence when entry-SP mapping fails."""
    if (
        instruction_access is None
        or operator.ne(instruction_access.displacement, displacement)
        or operator.ne(instruction_access.size, storage_size)
    ):
        return None
    cvar = _resolve_direct_stack_update_cvar_8616(
        codegen,
        displacement,
        storage_size,
    )
    if not isinstance(cvar, structured_c.CVariable):
        return None
    _ensure_stack_cvar_min_width_8616(codegen, cvar, storage_size)
    _ensure_positive_bp_stack_arg_8616(codegen, cvar, target_type)
    return cvar


@cython.ccall
def stack_cvar_for_stable_ss_linear_access_8616(
    codegen: StructuredAstValue,
    access: RealModeLinearStackAccess8616,
    *,
    instruction_access: InstructionBpStackAccess8616 | None = None,
    owner_hint: StackValueOwnerHint8616 | None = None,
    require_lvalue: cython.bint = False,
) -> StructuredAstValue | None:
    """Materialize a proven SS access, retaining exact instruction evidence."""
    cfunc: object
    existing: object
    requested_size: object
    variables_in_use: object
    if access.entry_sp_offset is not None:
        if access.width is None or access.width <= 0:
            return None
        return materialize_stack_cvar_at_offset_from_facts_8616(
            codegen, access.entry_sp_offset, access.width, publish_machine_bp=False,
        )
    cfunc = getattr(codegen, "cfunc", None)
    if cfunc is None:
        return None
    displacement = _canonical_stack_offset_8616(access.displacement)
    if not isinstance(displacement, int):
        return None
    if not _positive_bp_stack_access_has_arg_evidence_8616(codegen, displacement, access.width):
        codegen._inertia_positive_bp_stack_access_without_arg_evidence_refused_8616 = (
            int(getattr(codegen, "_inertia_positive_bp_stack_access_without_arg_evidence_refused_8616", 0) or 0) + 1
        )
        return None
    target_type = _type_for_access_width_8616(access.width)
    requested_size = int(access.width) if isinstance(access.width, int) and access.width > 0 else None
    variables_in_use = getattr(cfunc, "variables_in_use", None)
    projected_value = (
        project_stack_value_range_8616(
            codegen,
            displacement,
            requested_size,
            owner_hint=owner_hint,
            require_lvalue=require_lvalue,
        )
        if requested_size is not None
        else None
    )
    projected = _projected_stack_cvar_8616(
        projected_value, target_type, variables_in_use, codegen
    )
    if projected is not _NO_STACK_PROJECTION_8616:
        return projected
    existing = _existing_stack_cvar_8616(
        codegen, cfunc, displacement, requested_size, require_lvalue, target_type, variables_in_use
    )
    if existing is not None:
        return existing
    return _materialize_ss_access_cvar_8616(
        codegen, displacement, requested_size, instruction_access, target_type
    )


@cython.ccall
def _materialize_ss_access_cvar_8616(
    codegen: StructuredAstValue,
    displacement: cython.longlong,
    requested_size: int | None,
    instruction_access: InstructionBpStackAccess8616 | None,
    target_type: StructuredAstValue,
) -> StructuredAstValue | None:
    """Materialize the access cvar from facts or the entry-SP fallback."""
    entry_sp_offset: object
    storage_size = requested_size or 1
    entry_sp_offset = entry_sp_offset_for_machine_bp_range_8616(
        codegen,
        displacement,
        storage_size,
    )
    if entry_sp_offset is None:
        return _entry_sp_fallback_cvar_8616(
            codegen, displacement, storage_size, instruction_access, target_type
        )
    cvar = materialize_stack_cvar_at_offset_from_facts_8616(
        codegen,
        entry_sp_offset,
        storage_size,
        machine_bp_offset=displacement,
        preferred_name=_preferred_stack_object_name_8616(
            displacement,
            codegen=codegen,
            byte_size=storage_size,
            known_bindings=_stack_bindings_from_codegen_8616(codegen),
        ),
    )
    if not isinstance(cvar, structured_c.CVariable):
        return None
    if cvar.variable_type is None:
        cvar.variable_type = target_type
    _ensure_positive_bp_stack_arg_8616(codegen, cvar, target_type)
    return cvar


def _resolve_direct_stack_update_cvar_8616(
    codegen: StructuredAstValue, offset: cython.longlong, width: cython.longlong
) -> StructuredAstValue | None:
    """Resolve a stack update through the active registry, including old AST clones."""
    unified: object
    variables_in_use: object
    frame_owner = _frame_object_owner_cvar_8616(codegen, offset, width)
    if frame_owner is not None:
        return frame_owner
    projected = stack_cvar_for_machine_bp_range_8616(codegen, offset, width)
    if isinstance(projected, structured_c.CVariable):
        _apply_preferred_stack_cvar_name_8616(projected, offset, codegen)
        _ensure_stack_cvar_has_identifier_8616(codegen, projected, offset)
        _ensure_stack_cvar_min_width_8616(codegen, projected, width)
        return projected
    candidates: list[tuple[cython.longlong, cython.longlong, StructuredAstValue]] = []
    seen_candidate_ids: set[cython.longlong] = set()
    _stack_update_cvar_candidates_from_registry_8616(codegen, offset, width, seen_candidate_ids, candidates)
    _stack_update_cvar_candidates_from_ast_8616(codegen, offset, width, seen_candidate_ids, candidates)
    if candidates:
        candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
        selected = candidates[0][2]
        _ensure_stack_cvar_min_width_8616(codegen, selected, width)
        publish_selected_stack_cvar_projection_8616(
            codegen, selected, bp_offset=offset, size=width,
            entry_sp_offset=entry_sp_offset_for_machine_bp_range_8616(codegen, offset, width),
        )
        return selected

    materialized = _materialize_stack_update_cvar_8616(codegen, offset, width)
    if isinstance(materialized, structured_c.CVariable):
        return materialized

    target_type = _prototype_arg_type_for_bp_offset_8616(codegen, offset) or _type_for_access_width_8616(width)
    variable = SimStackVariable(
        offset,
        width,
        base="bp",
        name=_preferred_stack_object_name_8616(offset, codegen=codegen),
        region=getattr(getattr(codegen, "cfunc", None), "addr", None),
    )
    cvar = structured_c.CVariable(variable, variable_type=target_type, codegen=codegen)
    variables_in_use = getattr(getattr(codegen, "cfunc", None), "variables_in_use", None)
    if isinstance(variables_in_use, dict):
        variables_in_use[variable] = cvar
    unified = getattr(getattr(codegen, "cfunc", None), "unified_local_vars", None)
    if isinstance(unified, dict):
        unified[variable] = {(cvar, getattr(cvar, "variable_type", None))}
    publish_selected_stack_cvar_projection_8616(
        codegen, cvar, bp_offset=offset, size=width,
        entry_sp_offset=entry_sp_offset_for_machine_bp_range_8616(codegen, offset, width),
    )
    return cvar


@cython.ccall
def _resolve_direct_stack_read_cvar_8616(
    codegen: StructuredAstValue,
    offset: cython.longlong,
    width: cython.longlong,
) -> StructuredAstValue | None:
    """Resolve an exact stack read or its existing same-base storage owner."""
    owner: object
    projected = stack_cvar_for_machine_bp_range_8616(codegen, offset, width)
    if isinstance(projected, structured_c.CVariable):
        return projected
    owner = _resolve_existing_direct_stack_owner_cvar_8616(codegen, offset, width)
    if owner is not None:
        return owner
    return _resolve_direct_stack_update_cvar_8616(codegen, offset, width)


@cython.ccall
def _direct_stack_update_source_expr_8616(
    codegen: StructuredCodegenValue, fact: DirectStackUpdateFact8616
) -> StructuredAstValue:
    base: object
    index: object
    source_expr: object
    target_type = _bind_type_to_codegen_arch_8616(codegen, _type_for_access_width_8616(fact.width))
    source_expr = None
    if fact.source_kind is DirectStackUpdateSourceKind8616.IMMEDIATE:
        value = fact.source_value if isinstance(fact.source_value, int) else abs(int(fact.delta))
        source_expr = structured_c.CConstant(abs(int(value)), target_type, codegen=codegen)
    elif fact.source_kind is DirectStackUpdateSourceKind8616.STACK_SLOT:
        if not isinstance(fact.source_offset, int):
            return None
        source_expr = _resolve_direct_stack_update_cvar_8616(codegen, fact.source_offset, fact.width)
    elif fact.source_kind is DirectStackUpdateSourceKind8616.INDEXED_POINTER:
        if not isinstance(fact.source_base_offset, int) or not isinstance(fact.source_index_offset, int):
            return None
        if operator.ne(fact.source_index_scale, fact.width):
            return None
        base = _resolve_direct_stack_update_cvar_8616(codegen, fact.source_base_offset, 2)
        index = _resolve_direct_stack_update_cvar_8616(codegen, fact.source_index_offset, 2)
        if base is None or index is None:
            return None
        source_expr = structured_c.CIndexedVariable(
            base,
            index,
            variable_type=target_type,
            codegen=codegen,
        )
    if source_expr is None:
        return None
    if (
        fact.source_kind is not DirectStackUpdateSourceKind8616.IMMEDIATE
        and fact.operation
        in {
            DirectStackUpdateOp8616.SHIFT_LEFT,
            DirectStackUpdateOp8616.SHIFT_RIGHT,
        }
    ):
        source_expr = structured_c.CBinaryOp(
            "And",
            source_expr,
            structured_c.CConstant(0x1F, target_type, codegen=codegen),
            codegen=codegen,
        )
    return source_expr


_CALL_RESULT_CHILD_ATTRS_8616 = (
    "statements",
    "lhs",
    "rhs",
    "operand",
    "expr",
    "stmts",
    "init",
    "initializer",
    "iftrue",
    "iffalse",
    "iteration",
    "iterator",
    "body",
    "else_node",
    "switch",
    "default",
)


@cython.dataclasses.dataclass
class _CallResultCvarFinder8616:
    """Find the cvar receiving AX at a tagged call instruction."""

    project: AngrProjectValue
    call_ins_addr: cython.longlong
    normalized_call_name: object
    found: StructuredAstValue = None
    seen: object = field(default_factory=set)

    @cython.ccall
    def _visit_child_value_8616(self, value: object) -> None:
        """Visit one child attribute value (scalar or sequence)."""
        item: object
        if isinstance(value, (list, tuple)):
            for item in tuple(value):
                self.visit(item)
                if self.found is not None:
                    return
        elif value is not None:
            self.visit(value)

    @cython.ccall
    def _visit_children_8616(self, node: StructuredAstValue) -> None:
        """Recursively visit child attributes until a match is found."""
        condition_and_nodes: object
        value: object
        attr: object
        body: object
        condition: object
        for attr in _CALL_RESULT_CHILD_ATTRS_8616:
            if not hasattr(node, attr):
                continue
            with contextlib.suppress(Exception):
                value = getattr(node, attr)
            self._visit_child_value_8616(value)
            if self.found is not None:
                return
        condition_and_nodes = getattr(node, "condition_and_nodes", None)
        if condition_and_nodes:
            for condition, body in tuple(condition_and_nodes):
                self.visit(condition)
                if self.found is not None:
                    return
                self.visit(body)
                if self.found is not None:
                    return

    @cython.ccall
    def visit(self, node: object) -> None:
        """Visit one node, recording the first AX-writing call assignment."""
        if self.found is not None or node is None or id(node) in self.seen:
            return
        self.seen.add(id(node))
        if isinstance(node, structured_c.CAssignment) and _node_has_instruction_address_8616(
            node,
            self.project,
            self.call_ins_addr,
        ):
            callee_name = _function_call_name_8616(node.rhs)
            lhs = _strip_casts_8616(node.lhs)
            if (
                isinstance(lhs, structured_c.CVariable)
                and _cvar_register_name_8616(lhs) == "ax"
                and (self.normalized_call_name is None or operator.eq(callee_name, self.normalized_call_name))
            ):
                self.found = lhs
                return
        self._visit_children_8616(node)


@cython.ccall
def _call_result_cvar_at_instruction_8616(
    codegen: StructuredCodegenValue, project: AngrProjectValue, call_ins_addr: int | None, call_name: object
) -> StructuredAstValue:
    root: object
    if not isinstance(call_ins_addr, int):
        return None
    normalized_call_name = call_name.lstrip("_") if isinstance(call_name, str) else None
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if root is None:
        return None
    finder = _CallResultCvarFinder8616(project, call_ins_addr, normalized_call_name)
    finder.visit(root)
    return finder.found


@cython.ccall
def _function_pointer_stack_slot_type_8616(cvar: StructuredAstValue) -> SimTypePointer | None:
    if not isinstance(cvar, structured_c.CVariable):
        return None
    try:
        variable_type = cvar.variable_type
    except AttributeError:
        return None
    if not isinstance(variable_type, SimTypePointer):
        return None
    try:
        pointee = variable_type.pts_to
    except AttributeError:
        return None
    return variable_type if isinstance(pointee, SimTypeFunction) else None


@cython.ccall
def _default_near_function_pointer_type_8616(codegen: StructuredCodegenValue, width: cython.longlong) -> SimTypePointer:
    """Build an architecture-bound near pointer while preserving its concrete type."""
    arch: object
    project: object
    word_type = _type_for_access_width_8616(width)
    prototype = SimTypeFunction([word_type], word_type, variadic=False)
    project = getattr(codegen, "project", None)
    arch = getattr(project, "arch", None)
    if arch is not None:
        prototype = prototype.with_arch(arch)
    pointer_type = SimTypePointer(prototype)
    return cast(SimTypePointer, pointer_type.with_arch(arch)) if arch is not None else pointer_type


@cython.ccall
def _c_decl_type_for_function_pointer_target_8616(type_: StructuredAstValue) -> object:
    """Render a conservative C declaration type from a recovered function-pointer prototype."""
    if isinstance(type_, SimTypeChar):
        return "char" if bool(type_.signed) else "unsigned char"
    if isinstance(type_, SimTypeShort):
        return "short" if bool(type_.signed) else "unsigned short"
    if isinstance(type_, SimTypeInt):
        return "int" if bool(type_.signed) else "unsigned int"
    if isinstance(type_, SimTypeLong):
        return "long" if bool(type_.signed) else "unsigned long"
    return None


@cython.ccall
def _function_pointer_target_prototype_decl_8616(name: object, pointer_type: SimTypePointer) -> object:
    """Build a target declaration only from the recovered function-pointer type."""
    arg_decl_type: object
    prototype: object
    return_type: object
    arg_type: object
    idx: object
    if re.fullmatch(r"[A-Za-z_]\w*", name) is None:
        return None
    prototype = getattr(pointer_type, "pts_to", None)
    if not isinstance(prototype, SimTypeFunction):
        return None
    return_type = _c_decl_type_for_function_pointer_target_8616(getattr(prototype, "returnty", None))
    if return_type is None:
        return None
    args: list[str] = []
    for idx, arg_type in enumerate(_boundary_tuple_8616(getattr(prototype, "args", ()) or ())):
        arg_decl_type = _c_decl_type_for_function_pointer_target_8616(arg_type)
        if arg_decl_type is None:
            return None
        args.append(f"{arg_decl_type} a{idx}")
    return f"{return_type} {name}({', '.join(args) if args else 'void'});"


@cython.ccall
def _record_function_pointer_target_prototype_decl_8616(
    codegen: StructuredAstValue, resolved: DirectStackFunctionTarget8616, pointer_type: SimTypePointer
) -> None:
    """Record a binary-proven function-designator declaration for final rendering."""
    decl: object
    decl = _function_pointer_target_prototype_decl_8616(resolved.name, pointer_type)
    if decl is None:
        return
    existing = _boundary_tuple_8616(getattr(codegen, "_inertia_callsite_prototype_decls", ()) or ())
    if decl in existing:
        return
    codegen._inertia_callsite_prototype_decls = (*existing, decl)
    codegen._inertia_function_pointer_target_prototype_decl_count_8616 = (
        int(getattr(codegen, "_inertia_function_pointer_target_prototype_decl_count_8616", 0) or 0) + 1
    )


@cython.ccall
def _binary_direct_stack_callback_binding_8616(
    codegen: StructuredCodegenValue,
    project: AngrProjectValue,
    fact: DirectStackMoveFact8616,
    target: cython.longlong,
) -> object:
    """Bind a code offset only when binary caller and callee prove its ABI."""
    if fact.width != 2:
        return None
    result = prove_binary_near_callback_target_8616(
        project,
        codegen,
        stack_offset=fact.dst_offset,
        source_value=target,
        candidates=_direct_stack_move_call_target_candidates_8616(
            project, target, include_padding_aliases=False
        ),
    )
    if result.status is not BinaryCallbackTargetStatus8616.PROVEN or result.proof is None:
        return None
    proof = result.proof
    resolved = DirectStackFunctionTarget8616(
        name=proof.name,
        addr=proof.addr,
        evidence=DirectStackFunctionTargetEvidence8616.BINARY_CALL_FLOW,
    )
    pointer_type = cast(SimTypePointer, _function_pointer_type_8616(proof.parameter_fact, project.arch))
    return resolved, pointer_type


@cython.ccall
def _direct_stack_near_function_pointer_expr_8616(
    codegen: StructuredAstValue, fact: DirectStackMoveFact8616, dst_cvar: StructuredAstValue
) -> StructuredAstValue | None:
    binary_binding: object
    pointer_type: object
    project: object
    resolved: object
    if fact.source_kind is not DirectStackMoveSourceKind8616.IMMEDIATE:
        return None
    if not isinstance(fact.source_value, int):
        return None
    project = getattr(codegen, "project", None)
    if project is None:
        return None
    mask = (1 << (fact.width * 8)) - 1
    target = fact.source_value & mask
    resolved = (
        _direct_stack_function_target_8616(project, target, include_padding_aliases=False)
        if target != 0 else None
    )
    if resolved is None:
        binary_binding = _binary_direct_stack_callback_binding_8616(codegen, project, fact, target)
        if binary_binding is None:
            return None
        resolved, pointer_type = binary_binding
    else:
        pointer_type = _function_pointer_stack_slot_type_8616(dst_cvar)
        if pointer_type is None:
            pointer_type = _default_near_function_pointer_type_8616(codegen, fact.width)
    if isinstance(dst_cvar, structured_c.CVariable):
        dst_cvar.variable_type = pointer_type
    _record_function_pointer_target_prototype_decl_8616(codegen, resolved, pointer_type)
    variable = SimMemoryVariable(
        resolved.addr,
        fact.width,
        name=resolved.name,
        region=getattr(getattr(codegen, "cfunc", None), "addr", None),
    )
    return structured_c.CVariable(variable, variable_type=pointer_type, codegen=codegen)


@cython.ccall
def _low_byte_field_for_two_byte_aggregate_8616(
    codegen: StructuredAstValue,
    source: StructuredAstValue,
) -> StructuredAstValue | None:
    """Return field zero when a scalar low-byte use targets a proven two-byte aggregate."""
    aggregate_type = source.type if isinstance(source, structured_c.CExpression) else None
    if not isinstance(aggregate_type, SimStruct) or aggregate_type.size != 16:
        return None
    fields = tuple(aggregate_type.fields.items())
    if len(fields) != 2:
        return None
    field_name, field_type = fields[0]
    if not isinstance(field_type, SimTypeChar) or aggregate_type.offsets.get(field_name) != 0:
        return None
    return structured_c.CVariableField(
        source,
        structured_c.CStructField(aggregate_type, 0, field_name, codegen=codegen),
        codegen=codegen,
    )


@cython.ccall
def _stack_move_source_immediate_8616(
    codegen: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue | None,
    target_type: StructuredAstValue,
    *,
    reuse_call_result: cython.bint = True,
) -> StructuredAstValue | None:
    """Build the MOV source expression for immediate facts."""
    function_pointer_expr: object
    if not isinstance(fact.source_value, int):
        return None
    function_pointer_expr = _direct_stack_near_function_pointer_expr_8616(codegen, fact, dst_cvar)
    if function_pointer_expr is not None:
        return function_pointer_expr
    mask = (1 << (fact.width * 8)) - 1
    return structured_c.CConstant(fact.source_value & mask, target_type, codegen=codegen)


@cython.ccall
def _stack_move_source_stack_slot_8616(
    codegen: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue | None,
    target_type: StructuredAstValue,
    *,
    reuse_call_result: cython.bint = True,
) -> StructuredAstValue | None:
    """Build the MOV source expression for stack_slot facts."""
    source: object
    if not isinstance(fact.source_offset, int):
        return None
    source_width = fact.source_access_width if isinstance(fact.source_access_width, int) else fact.width
    source = _resolve_direct_stack_read_cvar_8616(codegen, fact.source_offset, source_width)
    if source is None:
        return None
    if fact.source_sign_extend and source_width < fact.width:
        signed_source_type = SimTypeChar(True) if source_width == 1 else SimTypeShort(True)
        cast_source = (
            _low_byte_field_for_two_byte_aggregate_8616(codegen, source) if source_width == 1 else None
        ) or source
        return CSemanticCast8616(
            target_type,
            signed_source_type,
            cast_source,
            codegen=codegen,
        )
    return source


def _stack_move_source_stack_aggregate_element_8616(
    codegen: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue | None,
    target_type: StructuredAstValue,
    *,
    reuse_call_result: cython.bint = True,
) -> StructuredAstValue | None:
    """Build the MOV source expression for stack_aggregate_element facts."""
    aggregate_cvar: object
    index_cvar: object
    if (
        not isinstance(fact.source_aggregate_base_offset, int)
        or not isinstance(fact.source_index_offset, int)
        or operator.ne(fact.source_access_width, fact.width)
    ):
        return None
    raw_facts = getattr(codegen, "_inertia_stack_aggregate_object_facts_8616", ()) or ()
    candidates = tuple(
        aggregate
        for aggregate in iter(raw_facts)
        if isinstance(aggregate, StackAggregateObjectFact8616)
        and operator.eq(aggregate.base_offset, fact.source_aggregate_base_offset)
        and operator.eq(aggregate.element_width, fact.source_access_width)
        and operator.eq(fact.source_index_byte_scale, aggregate.element_width)
    )
    if len(candidates) != 1:
        return None
    raw_cvars = getattr(codegen, "_inertia_stack_aggregate_cvars_8616", {}) or {}
    if not isinstance(raw_cvars, dict):
        return None
    aggregate_cvar = raw_cvars.get(candidates[0].base_offset)
    index_cvar = _resolve_direct_stack_update_cvar_8616(
        codegen,
        fact.source_index_offset,
        2,
    )
    if not isinstance(aggregate_cvar, structured_c.CVariable) or index_cvar is None:
        return None
    return structured_c.CIndexedVariable(aggregate_cvar, index_cvar, codegen=codegen)


@cython.ccall
def _stack_move_source_stack_slot_expr_8616(
    codegen: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue | None,
    target_type: StructuredAstValue,
    *,
    reuse_call_result: cython.bint = True,
) -> StructuredAstValue | None:
    """Build the MOV source expression for stack_slot_expr facts."""
    source: object
    if (
        not isinstance(fact.source_offset, int)
        or not isinstance(fact.source_immediate, int)
        or fact.source_op
        not in {
            DirectStackMoveExpressionOp8616.ADD,
            DirectStackMoveExpressionOp8616.SHL,
            DirectStackMoveExpressionOp8616.SIGNED_DIV2,
        }
    ):
        return None
    source = _resolve_direct_stack_update_cvar_8616(codegen, fact.source_offset, fact.width)
    if source is None:
        return None
    # angr's CBinaryOp compares operand sizes whenever the signedness differs, so
    # every operand type must carry the codegen's arch.
    _bind_c_expr_type_to_codegen_arch_8616(codegen, source)
    if fact.source_op is DirectStackMoveExpressionOp8616.ADD:
        immediate = int(fact.source_immediate)
        if immediate == 0:
            return source
        return structured_c.CBinaryOp(
            "Add" if immediate > 0 else "Sub",
            source,
            structured_c.CConstant(abs(immediate), target_type, codegen=codegen),
            codegen=codegen,
        )
    if fact.source_op is DirectStackMoveExpressionOp8616.SIGNED_DIV2:
        signed_type = _bind_type_to_codegen_arch_8616(codegen, SimTypeShort(True))
        signed_source = CSemanticCast8616(
            target_type,
            signed_type,
            source,
            codegen=codegen,
        )
        return structured_c.CBinaryOp(
            fact.source_op.value,
            signed_source,
            structured_c.CConstant(fact.source_immediate, signed_type, codegen=codegen),
            codegen=codegen,
        )
    return structured_c.CBinaryOp(
        fact.source_op.value,
        source,
        structured_c.CConstant(fact.source_immediate, target_type, codegen=codegen),
        codegen=codegen,
    )


@cython.ccall
def _stack_move_source_stack_slot_binary_expr_8616(
    codegen: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue | None,
    target_type: StructuredAstValue,
    *,
    reuse_call_result: cython.bint = True,
) -> StructuredAstValue | None:
    """Build the MOV source expression for stack_slot_binary_expr facts."""
    lhs: object
    rhs: object
    if (
        not isinstance(fact.source_offset, int)
        or not isinstance(fact.source_rhs_offset, int)
        or fact.source_op
        not in {
            DirectStackMoveExpressionOp8616.ADD,
            DirectStackMoveExpressionOp8616.SUB,
        }
    ):
        return None
    lhs = _resolve_direct_stack_update_cvar_8616(codegen, fact.source_offset, fact.width)
    rhs = _resolve_direct_stack_update_cvar_8616(codegen, fact.source_rhs_offset, fact.width)
    if lhs is None or rhs is None:
        return None
    _bind_c_expr_type_to_codegen_arch_8616(codegen, lhs)
    _bind_c_expr_type_to_codegen_arch_8616(codegen, rhs)
    if fact.source_op is DirectStackMoveExpressionOp8616.SUB:
        signed_type = SimTypeShort(True) if fact.width == 2 else SimTypeChar(True)
        signed_type = _bind_type_to_codegen_arch_8616(codegen, signed_type)
        lhs = CSemanticCast8616(target_type, signed_type, lhs, codegen=codegen)
        rhs = CSemanticCast8616(target_type, signed_type, rhs, codegen=codegen)
    return structured_c.CBinaryOp(fact.source_op.value, lhs, rhs, codegen=codegen)


@cython.ccall
def _stack_move_source_global_expr_8616(
    codegen: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue | None,
    target_type: StructuredAstValue,
    *,
    reuse_call_result: cython.bint = True,
) -> StructuredAstValue | None:
    """Build the MOV source expression for global_expr facts."""
    project: object
    source: object
    if not isinstance(fact.source_global_displacement, int):
        return None
    project = getattr(codegen, "project", None)
    name = _direct_global_update_name_8616(
        project,
        getattr(getattr(codegen, "cfunc", None), "addr", None),
        fact.source_global_displacement,
    )
    record_scalar_global_declaration_spec_8616(
        codegen,
        ctype=ctype_for_global_width_8616(fact.width),
        name=name,
    )
    global_expr = structured_c.CVariable(
        SimMemoryVariable(
            fact.source_global_displacement & 0xFFFF,
            fact.width,
            name=name,
            region=getattr(getattr(codegen, "cfunc", None), "addr", None),
        ),
        variable_type=target_type,
        codegen=codegen,
    )
    if fact.source_kind is DirectStackMoveSourceKind8616.GLOBAL_MINUS_STACK_SLOT:
        if not isinstance(fact.source_offset, int):
            return None
        source = _resolve_direct_stack_update_cvar_8616(codegen, fact.source_offset, fact.width)
        if source is None:
            return None
        return structured_c.CBinaryOp("Sub", global_expr, source, codegen=codegen)
    if fact.source_op is DirectStackMoveExpressionOp8616.ADD and isinstance(fact.source_immediate, int):
        if fact.source_immediate == 0:
            return global_expr
        return structured_c.CBinaryOp(
            "Add" if fact.source_immediate > 0 else "Sub",
            global_expr,
            structured_c.CConstant(
                abs(fact.source_immediate),
                target_type,
                codegen=codegen,
            ),
            codegen=codegen,
        )
    if fact.source_op is DirectStackMoveExpressionOp8616.SIGNED_DIV2 and isinstance(fact.source_immediate, int):
        signed_type = SimTypeShort(True)
        return structured_c.CBinaryOp(
            fact.source_op.value,
            CSemanticCast8616(target_type, signed_type, global_expr, codegen=codegen),
            structured_c.CConstant(fact.source_immediate, signed_type, codegen=codegen),
            codegen=codegen,
        )
    return global_expr


@cython.ccall
def _stack_move_source_global_minus_segmented_8616(
    codegen: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue | None,
    target_type: StructuredAstValue,
    *,
    reuse_call_result: cython.bint = True,
) -> StructuredAstValue | None:
    """Build the MOV source expression for global_minus_segmented facts."""
    project: object
    right_expr: object
    if not isinstance(fact.source_global_displacement, int):
        return None
    right_expr = _segmented_memory_source_expr_8616(codegen, fact)
    if right_expr is None:
        return None
    project = getattr(codegen, "project", None)
    name = _direct_global_update_name_8616(
        project,
        getattr(getattr(codegen, "cfunc", None), "addr", None),
        fact.source_global_displacement,
    )
    record_scalar_global_declaration_spec_8616(
        codegen,
        ctype=ctype_for_global_width_8616(2),
        name=name,
    )
    left_expr = structured_c.CVariable(
        SimMemoryVariable(
            fact.source_global_displacement & 0xFFFF,
            2,
            name=name,
            region=getattr(getattr(codegen, "cfunc", None), "addr", None),
        ),
        variable_type=_type_for_access_width_8616(2),
        codegen=codegen,
    )
    return structured_c.CBinaryOp("Sub", left_expr, right_expr, codegen=codegen)


@cython.ccall
def _stack_move_source_zero_arg_call_return_8616(
    codegen: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue | None,
    target_type: StructuredAstValue,
    *,
    reuse_call_result: cython.bint = True,
) -> StructuredAstValue | None:
    """Build the MOV source expression for zero_arg_call_return facts."""
    if not isinstance(fact.source_call_name, str) or not isinstance(fact.source_call_ins_addr, int):
        return None
    return structured_c.CFunctionCall(
        fact.source_call_name,
        None,
        [],
        codegen=codegen,
        tags={"ins_addr": fact.source_call_ins_addr},
    )


@cython.ccall
def _stack_move_source_signed_idiv_remainder_8616(
    codegen: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue | None,
    target_type: StructuredAstValue,
    *,
    reuse_call_result: cython.bint = True,
) -> StructuredAstValue | None:
    """Build the MOV source expression for signed_idiv_remainder facts."""
    dividend: object
    divisor: object
    project: object
    stats: object
    if (
        not isinstance(fact.source_offset, int)
        or fact.source_op is not DirectStackMoveExpressionOp8616.MOD
        or not isinstance(fact.source_call_target, int)
    ):
        return None
    project = getattr(codegen, "project", None)
    call_name = fact.source_call_name
    callee = None
    if project is not None:
        call_name, callee, _resolved_call_target = _callee_name_for_direct_stack_move_8616(
            project,
            fact.source_call_target,
        )
    if not isinstance(call_name, str) or not call_name:
        call_name = f"sub_{int(fact.source_call_target):x}"
    dividend = None
    if reuse_call_result and project is not None:
        dividend = _call_result_cvar_at_instruction_8616(
            codegen,
            project,
            fact.source_call_ins_addr,
            call_name,
        )
    if dividend is None:
        call_tags = (
            {"ins_addr": fact.source_call_ins_addr}
            if isinstance(fact.source_call_ins_addr, int)
            else None
        )
        dividend = structured_c.CFunctionCall(
            call_name,
            callee,
            [],
            codegen=codegen,
            tags=call_tags,
        )
    else:
        stats = getattr(codegen, "_inertia_direct_stack_move_lowering_8616", None)
        if isinstance(stats, dict):
            stats["call_result_reused_count"] = int(stats.get("call_result_reused_count", 0) or 0) + 1
    divisor = _resolve_direct_stack_update_cvar_8616(codegen, fact.source_offset, fact.width)
    if divisor is None:
        return None
    divisor_expr = divisor
    if isinstance(fact.source_immediate, int) and fact.source_immediate != 0:
        divisor_expr = structured_c.CBinaryOp(
            "Add" if fact.source_immediate > 0 else "Sub",
            divisor,
            structured_c.CConstant(abs(int(fact.source_immediate)), target_type, codegen=codegen),
            codegen=codegen,
        )
    signed_type = SimTypeShort(True)
    return structured_c.CBinaryOp(
        fact.source_op.value,
        CSemanticCast8616(target_type, signed_type, dividend, codegen=codegen),
        CSemanticCast8616(target_type, signed_type, divisor_expr, codegen=codegen),
        codegen=codegen,
    )


@cython.ccall
def _stack_move_source_wide_call_return_stack_arith_8616(
    codegen: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue | None,
    target_type: StructuredAstValue,
    *,
    reuse_call_result: cython.bint = True,
) -> StructuredAstValue | None:
    """Build the MOV source expression for wide_call_return_stack_arith facts."""
    project: object
    stack_expr: object
    if (
        not isinstance(fact.source_offset, int)
        or fact.source_op is not DirectStackMoveExpressionOp8616.ADD
        or not isinstance(fact.source_call_target, int)
    ):
        return None
    project = getattr(codegen, "project", None)
    call_name = fact.source_call_name
    callee = None
    if project is not None:
        call_name, callee, _resolved_call_target = _callee_name_for_direct_stack_move_8616(
            project,
            fact.source_call_target,
        )
    if not isinstance(call_name, str) or not call_name:
        call_name = f"sub_{int(fact.source_call_target):x}"
    call_tags = (
        {"ins_addr": fact.source_call_ins_addr}
        if isinstance(fact.source_call_ins_addr, int)
        else None
    )
    call_expr = structured_c.CFunctionCall(
        call_name,
        callee,
        [],
        codegen=codegen,
        tags=call_tags,
    )
    stack_expr = _resolve_direct_stack_update_cvar_8616(codegen, fact.source_offset, 4)
    if stack_expr is None:
        return None
    return structured_c.CBinaryOp(
        fact.source_op.value,
        call_expr,
        stack_expr,
        codegen=codegen,
    )


@cython.ccall
def _segmented_memory_source_expr_8616(
    codegen: StructuredAstValue,
    fact: DirectStackMoveFact8616,
) -> StructuredAstValue | None:
    arch: object
    index_expr: object
    project: object
    if (
        not isinstance(fact.source_segment_name, str)
        or not isinstance(fact.source_displacement, int)
        or not isinstance(fact.source_index_offset, int)
        or not isinstance(fact.source_index_shift, int)
        or fact.source_access_width not in {1, 2}
    ):
        return None
    project = getattr(codegen, "project", None)
    arch = getattr(project, "arch", None)
    reg_info = getattr(arch, "registers", {}).get(fact.source_segment_name.lower()) if arch is not None else None
    if not isinstance(reg_info, tuple) or len(reg_info) < 2:
        return None
    segment_type = SimTypeShort(False)
    with contextlib.suppress(Exception):
        segment_type = segment_type.with_arch(arch)
    segment_expr = structured_c.CVariable(
        SimRegisterVariable(reg_info[0], reg_info[1], name=fact.source_segment_name.lower()),
        variable_type=segment_type,
        codegen=codegen,
    )
    index_expr = _resolve_direct_stack_update_cvar_8616(codegen, fact.source_index_offset, 2)
    if index_expr is None:
        return None
    offset_type = _bind_type_to_codegen_arch_8616(codegen, _type_for_access_width_8616(2))
    if fact.source_index_shift:
        index_expr = structured_c.CBinaryOp(
            "Shl",
            index_expr,
            structured_c.CConstant(fact.source_index_shift, offset_type, codegen=codegen),
            codegen=codegen,
        )
    displacement = structured_c.CConstant(fact.source_displacement, offset_type, codegen=codegen)
    offset_expr = structured_c.CBinaryOp("Add", displacement, index_expr, codegen=codegen)
    macro_name = "SEG_U8" if int(fact.source_access_width) == 1 else "SEG_U16"
    return structured_c.CFunctionCall(
        macro_name,
        None,
        [segment_expr, offset_expr],
        codegen=codegen,
        tags={"inertia_x86_16_runtime_segment_helper": macro_name},
    )


@cython.ccall
def _stack_move_source_segmented_memory_8616(
    codegen: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue | None,
    target_type: StructuredAstValue,
    *,
    reuse_call_result: cython.bint = True,
) -> StructuredAstValue | None:
    """Build the MOV source expression for segmented-memory facts."""
    return _segmented_memory_source_expr_8616(codegen, fact)


@cython.ccall
def _direct_stack_move_source_expr_8616(
    codegen: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue | None = None,
    *,
    reuse_call_result: cython.bint = True,
) -> StructuredAstValue | None:
    """Build a C expression for a binary-proven direct stack MOV source."""
    handler: object
    target_type = _bind_type_to_codegen_arch_8616(codegen, _type_for_access_width_8616(fact.width))
    dispatch = {
        DirectStackMoveSourceKind8616.IMMEDIATE: _stack_move_source_immediate_8616,
        DirectStackMoveSourceKind8616.STACK_SLOT: _stack_move_source_stack_slot_8616,
        DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT: _stack_move_source_stack_aggregate_element_8616,
        DirectStackMoveSourceKind8616.STACK_SLOT_EXPR: _stack_move_source_stack_slot_expr_8616,
        DirectStackMoveSourceKind8616.STACK_SLOT_BINARY_EXPR: _stack_move_source_stack_slot_binary_expr_8616,
        DirectStackMoveSourceKind8616.GLOBAL_MINUS_SEGMENTED_MEMORY: _stack_move_source_global_minus_segmented_8616,
        DirectStackMoveSourceKind8616.ZERO_ARG_CALL_RETURN: _stack_move_source_zero_arg_call_return_8616,
        DirectStackMoveSourceKind8616.SIGNED_IDIV_REMAINDER: _stack_move_source_signed_idiv_remainder_8616,
        DirectStackMoveSourceKind8616.WIDE_CALL_RETURN_STACK_ARITH: _stack_move_source_wide_call_return_stack_arith_8616,
        DirectStackMoveSourceKind8616.SEGMENTED_MEMORY: _stack_move_source_segmented_memory_8616,
    }
    global_kinds = {
        DirectStackMoveSourceKind8616.GLOBAL_EXPR,
        DirectStackMoveSourceKind8616.GLOBAL_MINUS_STACK_SLOT,
    }
    if fact.source_kind in global_kinds:
        return _stack_move_source_global_expr_8616(
            codegen,
            fact,
            dst_cvar,
            target_type,
            reuse_call_result=reuse_call_result,
        )
    handler = dispatch.get(fact.source_kind)
    if handler is None:
        return None
    return handler(
        codegen,
        fact,
        dst_cvar,
        target_type,
        reuse_call_result=reuse_call_result,
    )


@cython.ccall
def _direct_stack_move_assignment_8616(
    codegen: StructuredCodegenValue,
    dst_cvar: StructuredAstValue,
    source_expr: StructuredAstValue,
    tags: StructuredAstValue = None,
) -> StructuredAstValue:
    return structured_c.CAssignment(dst_cvar, source_expr, codegen=codegen, tags=tags)


@cython.ccall
def _direct_stack_move_global_index_cvar_8616(
    codegen: StructuredCodegenValue, displacement: cython.longlong
) -> StructuredAstValue:
    """Resolve or materialize the direct global feeding an indexed stack store."""
    root: object
    variables_in_use: object
    node: object
    name = _direct_global_update_name_8616(
        getattr(codegen, "project", None),
        getattr(getattr(codegen, "cfunc", None), "addr", None),
        displacement,
    )
    record_scalar_global_declaration_spec_8616(
        codegen,
        ctype=ctype_for_global_width_8616(2),
        name=name,
    )
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CVariable):
            continue
        variable = node.variable
        if isinstance(variable, SimMemoryVariable) and operator.eq(getattr(variable, "addr", None), (displacement & 0xFFFF)):
            return node
    variable = SimMemoryVariable(
        displacement & 0xFFFF,
        2,
        name=name,
        region=getattr(getattr(codegen, "cfunc", None), "addr", None),
    )
    cvar = structured_c.CVariable(variable, variable_type=_type_for_access_width_8616(2), codegen=codegen)
    variables_in_use = getattr(getattr(codegen, "cfunc", None), "variables_in_use", None)
    if isinstance(variables_in_use, dict):
        variables_in_use[variable] = cvar
    return cvar


def _stack_aggregate_destination_8616(
    codegen: StructuredCodegenValue,
    fact: DirectStackMoveFact8616,
    index_expr: object,
) -> StructuredAstValue | None:
    """Project a direct or indexed store through its proven aggregate object."""
    aggregate_cvar: object
    has_index_evidence = any(
        isinstance(value, int)
        for value in iter((
            fact.dst_index_global_displacement,
            fact.dst_index_stack_offset,
            fact.dst_index_immediate,
        ))
    )
    raw_facts = getattr(codegen, "_inertia_stack_aggregate_object_facts_8616", ()) or ()
    candidates = tuple(
        aggregate
        for aggregate in iter(raw_facts)
        if isinstance(aggregate, StackAggregateObjectFact8616)
        and operator.eq(fact.width, aggregate.element_width)
        and fact.dst_offset in aggregate.indexed_offsets
        and (not has_index_evidence or operator.eq(fact.dst_index_byte_scale, aggregate.element_width))
    )
    if len(candidates) != 1:
        return None
    aggregate = candidates[0]
    raw_cvars = getattr(codegen, "_inertia_stack_aggregate_cvars_8616", {}) or {}
    if not isinstance(raw_cvars, dict):
        return None
    aggregate_cvar = raw_cvars.get(aggregate.base_offset)
    if not isinstance(aggregate_cvar, structured_c.CVariable):
        return None
    if index_expr is None:
        if operator.ne(fact.dst_offset, aggregate.base_offset):
            return None
        index_expr = structured_c.CConstant(
            0,
            _type_for_access_width_8616(2),
            codegen=codegen,
        )
    displacement_delta = fact.dst_offset - aggregate.base_offset
    if displacement_delta % aggregate.element_width != 0:
        return None
    index_adjustment = displacement_delta // aggregate.element_width
    if index_adjustment:
        operation = "Add" if index_adjustment > 0 else "Sub"
        index_expr = structured_c.CBinaryOp(
            operation,
            index_expr,
            structured_c.CConstant(
                abs(index_adjustment),
                _type_for_access_width_8616(2),
                codegen=codegen,
            ),
            codegen=codegen,
        )
    return structured_c.CIndexedVariable(aggregate_cvar, index_expr, codegen=codegen)


@cython.ccall
def _direct_stack_move_index_expr_8616(
    codegen: StructuredCodegenValue, fact: DirectStackMoveFact8616
) -> tuple[StructuredAstValue, cython.bint]:
    """Resolve the destination index expression; (expr, supported)."""
    if isinstance(fact.dst_index_global_displacement, int):
        return _direct_stack_move_global_index_cvar_8616(codegen, fact.dst_index_global_displacement), True
    if isinstance(fact.dst_index_stack_offset, int):
        return _resolve_direct_stack_update_cvar_8616(codegen, fact.dst_index_stack_offset, 2), True
    if isinstance(fact.dst_index_immediate, int):
        return structured_c.CConstant(
            fact.dst_index_immediate & 0xFFFF,
            _type_for_access_width_8616(2),
            codegen=codegen,
        ), True
    if fact.dst_index_scale != 1:
        return None, False
    return None, True


def _stack_aggregate_covers_fact_8616(codegen: StructuredCodegenValue, fact: DirectStackMoveFact8616) -> cython.bint:
    """Check whether proven aggregate facts already cover this destination."""
    raw_aggregate_facts = getattr(codegen, "_inertia_stack_aggregate_object_facts_8616", ()) or ()
    return any(
        isinstance(aggregate, StackAggregateObjectFact8616)
        and operator.eq(fact.width, aggregate.element_width)
        and fact.dst_offset in aggregate.indexed_offsets
        for aggregate in iter(raw_aggregate_facts)
    )


@cython.ccall
def _promote_dst_cvar_to_array_8616(
    codegen: StructuredCodegenValue, dst_cvar: StructuredAstValue, width: StructuredAstValue
) -> None:
    """Give a scalar destination cvar a fixed-size array type for indexed writes."""
    if not isinstance(dst_cvar, structured_c.CVariable) or _cvar_has_array_type_8616(dst_cvar):
        return
    element_type = _bind_type_to_codegen_arch_8616(codegen, _type_for_access_width_8616(width))
    element_width = max(int(width or 1), 1)
    stack_variable = dst_cvar.variable
    storage_size = stack_variable.size if isinstance(stack_variable, SimStackVariable) else None
    array_len = (
        storage_size // element_width
        if isinstance(storage_size, int) and storage_size >= element_width and storage_size % element_width == 0
        else 1
    )
    dst_cvar.variable_type = _bind_type_to_codegen_arch_8616(
        codegen,
        SimTypeFixedSizeArray(element_type, array_len),
    )
    codegen._inertia_codegen_decl_refresh_required_8616 = True


@cython.ccall
def _frame_object_owner_cvar_8616(
    codegen: StructuredAstValue, offset: cython.longlong, width: cython.longlong,
) -> StructuredAstValue | None:
    """Return the object that owns a store range inside a call-addressed frame object.

    The destination itself is the object's field, built by
    ``_frame_object_member_destination_8616``: no scalar is resolved or
    created for a member range.
    """
    fact: object
    fact = frame_object_fact_for_range_8616(codegen, offset, width)
    if fact is None or not isinstance(fact.base_cvar, structured_c.CVariable):
        return None
    return fact.base_cvar


@cython.ccall
def _frame_object_member_destination_8616(
    codegen: StructuredAstValue, fact: DirectStackMoveFact8616, index_expr: object,
) -> StructuredAstValue | None:
    """Return the field destination of a direct store into a call-addressed frame object.

    An indexed store through the object's address is not a member store. A
    range no integer field holds in full has no field destination.
    """
    owner_cvar: object
    struct_type: object
    object_fact: object
    if index_expr is not None:
        return None
    object_fact = frame_object_fact_for_range_8616(codegen, fact.dst_offset, fact.width)
    if object_fact is None:
        return None
    owner_cvar = object_fact.base_cvar
    if not isinstance(owner_cvar, structured_c.CVariable):
        return None
    struct_type = declared_aggregate_type_8616(owner_cvar.type)
    if not isinstance(struct_type, SimStruct):
        return None
    return aggregate_member_lvalue_8616(
        codegen, owner_cvar, struct_type,
        byte_delta=fact.dst_offset - object_fact.base_offset, size=fact.width,
    )


def _direct_stack_move_destination_expr_8616(
    codegen: StructuredCodegenValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue,
) -> StructuredAstValue | None:
    """Build a scalar or binary-proven indexed BP stack destination."""
    aggregate_destination: object
    index_expr: object
    frame_member: object
    index_expr, index_supported = _direct_stack_move_index_expr_8616(codegen, fact)
    if not index_supported:
        return None
    frame_member = _frame_object_member_destination_8616(codegen, fact, index_expr)
    if frame_member is not None:
        return frame_member
    if stack_range_inside_frame_object_8616(codegen, fact.dst_offset, fact.width):
        return None
    aggregate_destination = _stack_aggregate_destination_8616(codegen, fact, index_expr)
    if aggregate_destination is not None:
        return aggregate_destination
    if _stack_aggregate_covers_fact_8616(codegen, fact):
        return None
    if fact.dst_index_byte_scale != 1:
        return None
    if index_expr is None:
        return dst_cvar
    _promote_dst_cvar_to_array_8616(codegen, dst_cvar, fact.width)
    if fact.dst_index_scale != 1:
        index_expr = structured_c.CBinaryOp(
            "Mul",
            index_expr,
            structured_c.CConstant(
                fact.dst_index_scale,
                _type_for_access_width_8616(2),
                codegen=codegen,
            ),
            codegen=codegen,
        )
    return structured_c.CIndexedVariable(dst_cvar, index_expr, codegen=codegen)
