# cython: language_level=3, infer_types=True
"""Expression primitives and BP-offset evidence for real-mode linear stack lowering.

Layer: Types/Lowering.
Responsibility: map access widths to types, read stack bindings and preferred stack object names, collect
proven BP offsets from alias facts, bindings, typed stack-probe facts and function blocks,
and normalize address-label and signed terms.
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
import os
from collections.abc import Iterator, Mapping
from typing import Any, cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimTypeChar, SimTypeFunction, SimTypeLong, SimTypePointer, SimTypeShort
from angr.sim_variable import SimMemoryVariable, SimRegisterVariable, SimStackVariable, SimVariable
from capstone.x86_const import X86_OP_MEM, X86_REG_BP

from inertia.alias.alias_model_impl import AliasStorageFacts, _StackSlotIdentity
from inertia.lowering.annotations import ANNOTATION_KEY
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616

from .linear_global_decomposition_cache import LinearGlobalCarrierKey8616
from .machine_stack_names import machine_bp_stack_object_name_8616
from .real_mode_linear_contracts import (
    DirectStackMoveFallbackDecision8616,
    StructuredAstValue,
    StructuredCodegenValue,
    _boundary_tuple_8616,
    _BpMemoryOperandOffsetCache8616,
    log,
)
from .semantic_cast import CSemanticCast8616
from .stack_lowering_from_facts import _canonical_stack_offset_8616
from .stack_probe_return_facts import TypedStackProbeReturnFact8616
from .stack_variable_binding import StackBaseBpBiasEvidence8616, StackVariableBinding, select_stack_annotation_spec_8616
from .stack_variable_coordinates import machine_bp_offset_for_stack_variable_8616


@cython.ccall
def _type_for_access_width_8616(width: int | None) -> StructuredAstValue:
    if width == 1:
        return SimTypeChar(False)
    if width == 4:
        return SimTypeLong(False)
    return SimTypeShort(False)


@cython.ccall
def _bind_type_to_codegen_arch_8616(codegen: StructuredCodegenValue, type_: object) -> StructuredAstValue:
    arch: object
    arch = getattr(getattr(codegen, "project", None), "arch", None)
    if arch is None or type_ is None or getattr(type_, "_arch", None) is not None:
        return type_
    if not hasattr(type_, "with_arch"):
        return type_
    try:
        return type_.with_arch(arch)
    except Exception:
        return type_


@cython.ccall
def _bind_c_expr_type_to_codegen_arch_8616(codegen: StructuredCodegenValue, expr: object) -> None:
    current_type: object
    if expr is None:
        return
    current_type = getattr(expr, "variable_type", None)
    bound_type = _bind_type_to_codegen_arch_8616(codegen, current_type)
    if bound_type is not current_type:
        with contextlib.suppress(Exception):
            expr.variable_type = bound_type


@cython.ccall
def _dereference_access_width_bytes_8616(node: StructuredAstValue) -> int | None:
    dst_type: object
    operand: object
    width_bits: object
    width_bits = getattr(getattr(node, "type", None), "size", None)
    if isinstance(width_bits, int) and width_bits > 0:
        return max(width_bits // 8, 1)
    operand = getattr(node, "operand", None)
    if isinstance(operand, structured_c.CTypeCast):
        dst_type = getattr(operand, "dst_type", None)
        pts_to = getattr(dst_type, "pts_to", None) if isinstance(dst_type, SimTypePointer) else None
        width = _type_size_bytes_8616(pts_to, default=0)
        if width > 0:
            return width
    return None


@cython.ccall
def _cvar_storage_size_bytes_8616(cvar: StructuredAstValue, variable: StructuredAstValue) -> int | None:
    candidates: list[cython.longlong] = []
    size = variable.size if isinstance(variable, SimVariable) else None
    if isinstance(size, int) and size > 0:
        candidates.append(size)
    variable_type = cvar.variable_type if isinstance(cvar, structured_c.CVariable) else None
    type_size = _type_size_bytes_8616(variable_type, default=0)
    if isinstance(type_size, int) and type_size > 0:
        candidates.append(type_size)
    if not candidates:
        return None
    return min(candidates)


@cython.ccall
def _stack_bindings_from_codegen_8616(codegen: StructuredCodegenValue) -> tuple[StackVariableBinding, ...]:
    """Adapt concrete angr stack variables to the owned lowering contract once."""
    variable: object
    try:
        cfunc = codegen.cfunc
        variables_in_use = cfunc.variables_in_use
    except AttributeError:
        # Dynamic angr/codegen boundary: partial codegen fixtures may omit the
        # variable-manager surface entirely.
        return ()
    if not isinstance(variables_in_use, Mapping):
        return ()
    bindings: list[StackVariableBinding] = []
    for variable in variables_in_use:
        if not isinstance(variable, SimStackVariable):
            continue
        offset = machine_bp_offset_for_stack_variable_8616(codegen, variable)
        size = variable.size
        if not isinstance(offset, int) or not isinstance(size, int) or size <= 0:
            continue
        bindings.append(
            StackVariableBinding(
                bp_offset=offset,
                size=size,
                var_name=variable.name,
            )
        )
    return tuple(bindings)


@cython.ccall
def _apply_preferred_stack_cvar_name_8616(
    cvar: StructuredAstValue, displacement: cython.longlong, codegen: StructuredAstValue
) -> None:
    """Apply the best known stack-object name to a CVariable surface."""
    target: object
    if not isinstance(cvar, structured_c.CVariable):
        return
    variable = cvar.variable
    byte_size = _cvar_storage_size_bytes_8616(cvar, variable)
    known_bindings = _stack_bindings_from_codegen_8616(codegen)
    preferred_name = _preferred_stack_object_name_8616(
        displacement,
        codegen=codegen,
        byte_size=byte_size,
        known_bindings=known_bindings,
    )
    if not isinstance(preferred_name, str) or not preferred_name:
        return
    for target in (variable, cvar.unified_variable):
        if target is None:
            continue
        with contextlib.suppress(Exception):
            if operator.ne(target.name, preferred_name):
                target.name = preferred_name


def _prototype_arg_type_for_bp_offset_8616(codegen: StructuredCodegenValue, offset: cython.longlong) -> StructuredAstValue | None:
    """Resolve a parameter type by its exact materialized BP coordinate."""
    cfunc: object
    variable: object
    arg_type: object
    argument: object
    proto: object
    if not isinstance(offset, int) or offset < 4:
        return None
    cfunc = getattr(codegen, "cfunc", None)
    physical_arguments = _boundary_tuple_8616(
        getattr(cfunc, "arg_list", ()) or ()
    )
    for proto in _candidate_function_prototypes_8616(codegen):
        prototype_arguments = _boundary_tuple_8616(
            getattr(proto, "args", ()) or ()
        )
        if prototype_arguments and operator.eq(len(physical_arguments), len(
            prototype_arguments
        )):
            physical_types: list[tuple[cython.longlong, StructuredAstValue]] = []
            for argument, arg_type in zip(
                physical_arguments,
                prototype_arguments,
                strict=True,
            ):
                variable = getattr(argument, "variable", None)
                bp_offset = (
                    machine_bp_offset_for_stack_variable_8616(codegen, variable)
                    if isinstance(variable, SimStackVariable)
                    else None
                )
                if not isinstance(bp_offset, int):
                    break
                physical_types.append((bp_offset, arg_type))
            else:
                matches = tuple(
                    arg_type
                    for bp_offset, arg_type in iter(physical_types)
                    if bp_offset == offset
                )
                return matches[0] if len(matches) == 1 else None
        current_offset = 4
        for arg_type in prototype_arguments:
            if current_offset == offset:
                return arg_type
            current_offset += max(2, _type_size_bytes_8616(arg_type))
    return None


@cython.ccall
def _canonical_arg_offset_8616(codegen: StructuredAstValue, arg: StructuredAstValue) -> int | None:
    """Return a canonical BP offset for an arg's backing stack variable."""
    arg_var: object
    arg_var = getattr(arg, "variable", None)
    if not isinstance(arg_var, SimStackVariable):
        return None
    return cast(
        "int | None",
        _canonical_stack_offset_8616(
            machine_bp_offset_for_stack_variable_8616(codegen, arg_var)
        ),
    )


@cython.ccall
def _bp_arg_offset_map_8616(codegen: StructuredAstValue, cfunc: StructuredAstValue) -> object:
    """Map positive BP argument offsets to their arg cvars."""
    arg_var: object
    arg: object
    arg_by_offset: dict[cython.longlong, StructuredAstValue] = {}
    for arg in _boundary_tuple_8616(getattr(cfunc, "arg_list", ()) or ()):
        arg_var = getattr(arg, "variable", None)
        arg_offset = _canonical_arg_offset_8616(codegen, arg)
        if isinstance(arg_var, SimStackVariable) and isinstance(arg_offset, int) and arg_offset > 2:
            arg_by_offset[arg_offset] = arg
    return arg_by_offset


@cython.ccall
def _prune_unified_stack_vars_at_offset_8616(
    codegen: StructuredAstValue, cfunc: StructuredAstValue, offset: cython.longlong
) -> None:
    """Drop stale unified-local entries aliasing the proven BP offset."""
    unified: object
    existing: object
    unified = getattr(cfunc, "unified_local_vars", None)
    if not isinstance(unified, dict):
        return
    for existing in tuple(unified.keys()):
        existing_offset = (
            _canonical_stack_offset_8616(
                machine_bp_offset_for_stack_variable_8616(codegen, existing)
            )
            if isinstance(existing, SimStackVariable)
            else None
        )
        if isinstance(existing, SimStackVariable) and existing_offset == offset:
            del unified[existing]


@cython.ccall
def _rebuild_cfunc_prototype_8616(codegen: StructuredAstValue, cfunc: StructuredAstValue) -> None:
    """Rebuild the function prototype from the reconciled arg list."""
    arch: object
    arg_var: object
    proto_arg_type: object
    prototype: object
    arg: object
    prototype = getattr(cfunc, "functy", None) or getattr(cfunc, "prototype", None)
    return_type = getattr(prototype, "returnty", None) if prototype is not None else SimTypeShort(False)
    arg_types = []
    for arg in cfunc.arg_list:
        arg_var = getattr(arg, "variable", None)
        arg_offset = _canonical_arg_offset_8616(codegen, arg)
        proto_arg_type = (
            _prototype_arg_type_for_bp_offset_8616(codegen, arg_offset) if isinstance(arg_offset, int) else None
        )
        arg_storage_width = arg_var.size if isinstance(arg_var, SimStackVariable) else 0
        if (
            proto_arg_type is not None
            and isinstance(arg_storage_width, int)
            and _type_size_bytes_8616(proto_arg_type, default=0) < arg_storage_width
        ):
            proto_arg_type = None
        arg_type = proto_arg_type or getattr(arg, "variable_type", None) or SimTypeShort(False)
        if proto_arg_type is not None and operator.ne(getattr(arg, "variable_type", None), proto_arg_type):
            arg.variable_type = proto_arg_type
        arg_types.append(arg_type)
    arg_names = [
        getattr(getattr(arg, "variable", None), "name", None) or getattr(arg, "name", None) or f"arg_{idx}"
        for idx, arg in builtins.iter(enumerate(cfunc.arg_list))
    ]
    new_proto = SimTypeFunction(arg_types, return_type, arg_names=arg_names)
    arch = getattr(getattr(codegen, "project", None), "arch", None)
    if arch is not None:
        new_proto = new_proto.with_arch(arch)
    with contextlib.suppress(Exception):
        cfunc.functy = new_proto
    with contextlib.suppress(Exception):
        cfunc.prototype = new_proto


_NO_STACK_PROJECTION_8616 = object()


@cython.ccall
def _existing_stack_cvar_size_ok_8616(
    existing_size: int | None,
    requested_size: object,
    require_lvalue: cython.bint,
    displacement: cython.longlong,
) -> cython.bint:
    """Check the stored size of an existing cvar against the request."""
    return not (
        (requested_size is not None and isinstance(existing_size, int) and existing_size < requested_size)
        or (require_lvalue and requested_size is not None and operator.ne(existing_size, requested_size))
        or (
            displacement < 0
            and requested_size is not None
            and isinstance(existing_size, int)
            and operator.ne(existing_size, requested_size)
        )
    )


@cython.ccall
def _positive_stack_spec_lookup_bias_8616(stack_specs: object) -> cython.longlong:
    positive_offsets = {int(key) for key in iter(stack_specs) if isinstance(key, int) and key > 0}
    # Some debug/object-file stack maps are biased by the near return address:
    # source arg0 is recorded at +2 while the linked binary uses BP+4. Pick one
    # bias for all positive argument slots; probing offset and offset-2 per slot
    # can collapse BP+4 and BP+6 onto the same source name.
    if 2 in positive_offsets and 6 not in positive_offsets:
        return -2
    return 0


@cython.ccall
def _stack_object_func_8616(codegen: object, cfunc: object) -> StructuredAstValue:
    """Resolve the angr function backing the active cfunc."""
    func: object
    funcs: object
    try:
        func = codegen._func if codegen is not None else None
    except AttributeError:
        func = None
    if func is None and cfunc is not None:
        assert codegen is not None
        project = codegen.project
        try:
            funcs = project.kb.functions
        except AttributeError:
            # Tests and embedding callers may expose only the project arch.
            funcs = None
        func_addr = cfunc.addr
        if funcs is not None and isinstance(func_addr, int):
            with contextlib.suppress(Exception):
                func = funcs.function(addr=func_addr, create=False)
    return func


@cython.ccall
def _stack_spec_candidate_offsets_8616(
    offset: cython.longlong,
    codegen: object,
    stack_specs: object,
) -> object:
    """Build the ordered BP-offset candidates including stack-base biases."""
    candidate_offsets = [offset]
    stack_base_bias = None
    if isinstance(offset, int):
        try:
            stack_base_bias = codegen._inertia_active_stack_base_bp_bias_8616 if codegen is not None else None
        except AttributeError:
            stack_base_bias = None
        if not isinstance(stack_base_bias, int) and codegen is not None:
            with contextlib.suppress(Exception):
                stack_base_bias = _infer_stack_base_bp_bias_8616(codegen)
        if not isinstance(stack_base_bias, int) and codegen is not None and _has_bp_stack_alias_evidence_8616(codegen):
            stack_base_bias = 2
        if isinstance(stack_base_bias, int) and stack_base_bias != 0:
            candidate_offsets.append(offset - stack_base_bias)
    if isinstance(offset, int) and offset > 2:
        bias = _positive_stack_spec_lookup_bias_8616(stack_specs)
        if bias != 0:
            candidate_offsets.insert(0, offset + bias)
    return candidate_offsets


@cython.ccall
def _resolved_stack_spec_size_8616(
    offset: cython.longlong,
    byte_size: int | None,
    bindings: object,
) -> cython.longlong:
    """Pick the size for the stack annotation binding."""
    resolved_size = byte_size
    if not isinstance(resolved_size, int) or resolved_size <= 0:
        matching_sizes = [binding.size for binding in iter(bindings) if operator.eq(binding.bp_offset, offset)]
        resolved_size = max(matching_sizes, default=1)
    return resolved_size


@cython.ccall
def _preferred_stack_object_name_8616(
    offset: cython.longlong,
    codegen: StructuredCodegenValue = None,
    *,
    byte_size: int | None = None,
    known_bindings: object = None,
) -> object:
    """Return an annotation name only for the matching proven stack object."""
    func: object
    selected: object
    default_name = machine_bp_stack_object_name_8616(offset, codegen=codegen)
    cfunc = codegen.cfunc if codegen is not None else None
    func = _stack_object_func_8616(codegen, cfunc)
    try:
        info = func.info if func is not None else None
    except AttributeError:
        info = None
    annotations = info.get("x86_16_annotations") if isinstance(info, dict) else None
    stack_specs = annotations.get("stack_vars") if isinstance(annotations, dict) else None
    if not isinstance(stack_specs, dict):
        return default_name
    candidate_offsets = _stack_spec_candidate_offsets_8616(offset, codegen, stack_specs)
    bindings = known_bindings if known_bindings is not None else (
        _stack_bindings_from_codegen_8616(codegen) if codegen is not None else ()
    )
    binding = StackVariableBinding(
        offset, _resolved_stack_spec_size_8616(offset, byte_size, bindings), var_name=default_name
    )
    selected = select_stack_annotation_spec_8616(
        binding,
        stack_specs=stack_specs,
        candidate_offsets=candidate_offsets,
        known_bindings=bindings,
    )
    if selected is not None and selected.name is not None:
        selected_name = selected.name
        if isinstance(selected_name, str):
            return selected_name
    return default_name


@cython.ccall
def _strip_casts_8616(node: StructuredAstValue) -> StructuredAstValue:
    while isinstance(node, structured_c.CTypeCast):
        node = node.expr
    return node


@cython.ccall
def _constant_value_8616(node: StructuredAstValue) -> int | None:
    node = _strip_casts_8616(node)
    if isinstance(node, structured_c.CConstant) and isinstance(node.value, int):
        return node.value
    return None


@cython.ccall
def _sim_variable_global_address_8616(variable: StructuredAstValue) -> int | None:
    if isinstance(variable, SimMemoryVariable):
        addr = variable.addr
        return (int(addr) & 0xFFFF) if isinstance(addr, int) else None
    if isinstance(variable, SimVariable):
        # Internal fallback used by the structured codegen when a global address
        # label exists without a SimMemoryVariable identity.
        name = variable.name
        if isinstance(name, str) and len(name) == 6 and name.startswith("g_"):
            try:
                return int(name[2:], 16) & 0xFFFF
            except ValueError:
                return None
    return None


@cython.ccall
def _address_label_value_8616(node: StructuredAstValue, *, allow_sp_anchor: cython.bint = False) -> int | None:
    """Return an address literal carried by an address-label C expression.

    This is intentionally narrower than `_constant_value_8616`: it only applies
    inside real-mode effective-address decomposition, where a materialized
    `&global` label is evidence for an offset, not a pointer-valued data use.
    """
    addr: object
    node = _strip_casts_8616(node)
    if not isinstance(node, structured_c.CUnaryOp) or node.op != "Reference":
        return None
    operand = _strip_casts_8616(getattr(node, "operand", None))
    if not isinstance(operand, structured_c.CVariable):
        return None
    variable = operand.variable
    addr = _sim_variable_global_address_8616(variable)
    if addr is not None:
        return addr
    if allow_sp_anchor and isinstance(variable, SimStackVariable):
        base = variable.base
        offset = variable.offset
        if base == "sp" and offset == 0:
            return 0
    return None


def _term_contains_memory_address_label_8616(node: StructuredAstValue) -> cython.bint:
    child: object
    children: object
    expr: object
    variable: object
    attr: object
    pending: list[StructuredAstValue] = [_strip_casts_8616(node)]
    seen: set[cython.longlong] = set()
    while pending:
        expr = _strip_casts_8616(pending.pop())
        if expr is None:
            continue
        expr_id = id(expr)
        if expr_id in seen:
            continue
        seen.add(expr_id)
        if isinstance(expr, structured_c.CUnaryOp) and expr.op == "Reference":
            operand = _strip_casts_8616(expr.operand)
            variable = getattr(operand, "variable", None)
            if _sim_variable_global_address_8616(variable) is not None:
                return True
            pending.append(operand)
            continue
        for attr in ("lhs", "rhs", "operand", "expr", "index"):
            child = getattr(expr, attr, None)
            if child is not None:
                pending.append(child)
        for attr in ("args", "operands"):
            children = getattr(expr, attr, None)
            if isinstance(children, (list, tuple)):
                pending.extend(child for child in iter(children) if child is not None)
    return False


@cython.ccall
def _normalize_address_label_terms_8616(
    node: StructuredAstValue,
    codegen: StructuredCodegenValue = None,
    *,
    allow_sp_anchor: cython.bint = False,
) -> tuple[StructuredAstValue, cython.longlong]:
    """Fold address-label references to integer offsets inside EA arithmetic."""
    folded_value: object
    if isinstance(node, CSemanticCast8616):
        expression, count = _normalize_address_label_terms_8616(
            node.expr, codegen=codegen, allow_sp_anchor=allow_sp_anchor,
        )
        if not count:
            return node, 0
        # Required truncation/extension is part of the retained term's value,
        # even when address labels beneath it can be resolved to offsets.
        return CSemanticCast8616(
            node.src_type, node.dst_type, expression,
            codegen=node.codegen or codegen, tags=node.tags,
        ), count
    folded_value = _address_label_value_8616(node, allow_sp_anchor=allow_sp_anchor)
    if folded_value is not None:
        ctype = SimTypeShort(False)
        return structured_c.CConstant(
            folded_value,
            ctype,
            codegen=getattr(node, "codegen", None) or codegen,
        ), 1

    node = _strip_casts_8616(node)
    if isinstance(node, structured_c.CUnaryOp):
        operand, count = _normalize_address_label_terms_8616(
            node.operand,
            codegen=codegen,
            allow_sp_anchor=allow_sp_anchor,
        )
        if count:
            return structured_c.CUnaryOp(node.op, operand, codegen=node.codegen or codegen), count
        return node, 0
    if isinstance(node, structured_c.CBinaryOp):
        lhs, lhs_count = _normalize_address_label_terms_8616(
            node.lhs,
            codegen=codegen,
            allow_sp_anchor=allow_sp_anchor,
        )
        rhs, rhs_count = _normalize_address_label_terms_8616(
            node.rhs,
            codegen=codegen,
            allow_sp_anchor=allow_sp_anchor,
        )
        count = lhs_count + rhs_count
        if count:
            return structured_c.CBinaryOp(node.op, lhs, rhs, codegen=node.codegen or codegen), count
        return node, 0
    return node, 0


@cython.ccall
def _has_bp_stack_alias_evidence_8616(codegen: StructuredAstValue) -> cython.bint:
    facts: object
    variables_in_use: object
    fact: object
    variable: object
    facts = getattr(codegen, "_inertia_semantic_alias_facts", None)
    if isinstance(facts, list):
        for fact in facts:
            if not isinstance(fact, AliasStorageFacts):
                continue
            identity = fact.identity
            if not (isinstance(identity, tuple) and len(identity) >= 2 and identity[0] == "stack"):
                continue
            slot = identity[1]
            if isinstance(slot, _StackSlotIdentity) and slot.base == "bp":
                return True

    variables_in_use = getattr(getattr(codegen, "cfunc", None), "variables_in_use", None)
    if isinstance(variables_in_use, dict):
        for variable in variables_in_use:
            if isinstance(variable, SimStackVariable) and getattr(variable, "base", None) == "bp":
                return True
    return False


@cython.ccall
def _bp_offsets_from_alias_facts_8616(facts: StructuredAstValue) -> object:
    """Collect canonical BP offsets from stack-alias storage facts."""
    fact: object
    offsets: set[cython.longlong] = set()
    if not isinstance(facts, list):
        return offsets
    for fact in facts:
        if not isinstance(fact, AliasStorageFacts):
            continue
        identity = fact.identity
        if not (isinstance(identity, tuple) and len(identity) >= 2 and identity[0] == "stack"):
            continue
        slot = identity[1]
        if not isinstance(slot, _StackSlotIdentity) or slot.base != "bp":
            continue
        offset = _canonical_stack_offset_8616(slot.offset)
        if isinstance(offset, int):
            offsets.add(offset)
    return offsets


@cython.ccall
def _bp_offsets_from_bindings_8616(bindings: StructuredAstValue) -> object:
    """Collect canonical BP offsets from stack-variable bindings."""
    binding: object
    offsets: set[cython.longlong] = set()
    if not isinstance(bindings, tuple):
        return offsets
    for binding in bindings:
        if not isinstance(binding, StackVariableBinding):
            continue
        offset = _canonical_stack_offset_8616(binding.bp_offset)
        if isinstance(offset, int):
            offsets.add(offset)
    return offsets


@cython.ccall
def _bp_offset_of_stack_variable_8616(
    codegen: StructuredAstValue, variable: StructuredAstValue
) -> int | None:
    """Resolve a canonical BP offset for a SimStackVariable, or None."""
    if not isinstance(variable, SimStackVariable) or getattr(variable, "base", None) != "bp":
        return None
    return cast("int | None", _canonical_stack_offset_8616(machine_bp_offset_for_stack_variable_8616(codegen, variable)))


@cython.ccall
def _known_bp_stack_offsets_8616(codegen: StructuredAstValue) -> object:
    cfunc: object
    variables_in_use: object
    arg: object
    variable: object
    cfunc = getattr(codegen, "cfunc", None)
    variables_in_use = getattr(cfunc, "variables_in_use", None)
    arg_list = getattr(cfunc, "arg_list", ()) or ()

    offsets: set[cython.longlong] = set()
    offsets.update(_bp_offsets_from_alias_facts_8616(getattr(codegen, "_inertia_semantic_alias_facts", None)))
    offsets.update(_bp_offsets_from_bindings_8616(getattr(codegen, "_inertia_stack_variable_bindings", None)))

    if isinstance(variables_in_use, dict):
        for variable in variables_in_use:
            offset = _bp_offset_of_stack_variable_8616(codegen, variable)
            if isinstance(offset, int):
                offsets.add(offset)

    for arg in arg_list:
        offset = _bp_offset_of_stack_variable_8616(codegen, getattr(arg, "variable", None))
        if isinstance(offset, int):
            offsets.add(offset)

    offsets.update(_prototype_bp_stack_offsets_8616(codegen))
    offsets.update(_bp_memory_operand_offsets_from_function_blocks_8616(codegen))

    if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
        log.warning(
            "[ss-linear-lowering] known-bp-offsets function=%#x offsets=%s",
            getattr(getattr(codegen, "cfunc", None), "addr", -1) or -1,
            tuple(sorted(offsets)),
        )

    return offsets


def _typed_stack_probe_return_facts_8616(codegen: StructuredAstValue) -> tuple[TypedStackProbeReturnFact8616, ...]:
    """Return lowering-owned typed stack-probe facts attached to codegen."""
    facts = getattr(codegen, "_inertia_typed_stack_probe_return_facts", {}) or {}
    if not isinstance(facts, dict):
        return ()
    return tuple(fact for fact in builtins.iter(facts.values()) if isinstance(fact, TypedStackProbeReturnFact8616))


@cython.ccall
def _bp_stack_arg_offsets_8616(codegen: StructuredCodegenValue) -> object:
    variable: object
    arg: object
    offsets: set[cython.longlong] = set()
    for arg in getattr(getattr(codegen, "cfunc", None), "arg_list", ()) or ():
        variable = getattr(arg, "variable", None)
        if not isinstance(variable, SimStackVariable) or getattr(variable, "base", None) != "bp":
            continue
        offset = _canonical_stack_offset_8616(
            machine_bp_offset_for_stack_variable_8616(codegen, variable)
        )
        if isinstance(offset, int):
            offsets.add(offset)

    offsets.update(_prototype_bp_stack_offsets_8616(codegen))
    return offsets


@cython.ccall
def _bp_stack_abi_argument_region_offsets_8616(offsets: object) -> set[cython.longlong]:
    # In near BP-framed 16-bit C functions, BP+0 is saved BP and BP+2 is the
    # return address. Positive data arguments begin at BP+4. If this filtered
    # set is still ambiguous, carrier inference refuses instead of guessing.
    return {offset for offset in iter(offsets) if offset >= 4}


@cython.ccall
def _type_size_bytes_8616(type_: StructuredAstValue, *, default: cython.longlong = 2) -> cython.longlong:
    bits: object
    if isinstance(type_, SimTypeChar):
        return 1
    if isinstance(type_, SimTypeShort):
        return 2
    try:
        bits = getattr(type_, "size", None)
    except ValueError:
        bits = None
    if isinstance(bits, int) and bits > 0:
        return max(1, (bits + 7) // 8)
    return default


@cython.ccall
def _owner_candidate_prototypes_8616(
    codegen: StructuredAstValue, cfunc: StructuredAstValue
) -> tuple[list[StructuredAstValue], list[StructuredAstValue]]:
    """Return (proven, deferred) prototypes collected from function owners."""
    func_addr: object
    kb: object
    owner: object
    project: object
    proto: object
    proven: list[StructuredAstValue] = []
    deferred: list[StructuredAstValue] = []
    project = getattr(codegen, "project", None)
    func_addr = getattr(cfunc, "addr", None)
    owner_candidates = [
        getattr(codegen, "_func", None),
        getattr(codegen, "function", None),
        getattr(codegen, "func", None),
    ]
    kb = getattr(project, "kb", None) if project is not None else None
    if kb is not None and isinstance(func_addr, int):
        with contextlib.suppress(Exception):
            owner_candidates.append(kb.functions.function(addr=func_addr, create=False))

    for owner in owner_candidates:
        info = getattr(owner, "info", None) if owner is not None else None
        annotations = info.get(ANNOTATION_KEY) if isinstance(info, Mapping) else None
        annotated_prototype = annotations.get("prototype") if isinstance(annotations, Mapping) else None
        if isinstance(annotated_prototype, SimTypeFunction) and annotated_prototype not in proven:
            proven.append(annotated_prototype)
        proto = getattr(owner, "prototype", None) if owner is not None else None
        if proto is None:
            continue
        if getattr(owner, "is_prototype_guessed", True) is False:
            if proto not in proven:
                proven.append(proto)
        elif proto not in deferred:
            deferred.append(proto)
    return proven, deferred


@cython.ccall
def _candidate_function_prototypes_8616(codegen: StructuredCodegenValue) -> tuple[StructuredAstValue, ...]:
    cfunc: object
    proto: object
    attr: object
    cfunc = getattr(codegen, "cfunc", None)
    prototypes, deferred_owner_prototypes = _owner_candidate_prototypes_8616(codegen, cfunc)
    for attr in ("functy", "prototype"):
        proto = getattr(cfunc, attr, None)
        if proto is not None and proto not in prototypes:
            prototypes.append(proto)
    for proto in deferred_owner_prototypes:
        if proto not in prototypes:
            prototypes.append(proto)
    return tuple(prototypes)


@cython.ccall
def _prototype_bp_stack_offsets_8616(codegen: StructuredAstValue) -> object:
    """Return BP argument offsets implied by known function prototypes."""
    cached: object
    cfunc: object
    arg_type: object
    proto: object
    cfunc = getattr(codegen, "cfunc", None)
    cached = getattr(codegen, "_inertia_preserved_prototype_bp_stack_offsets_8616", None)
    offsets: object = (
        set(cached[1]) if isinstance(cached, tuple) and len(cached) == 2 and cached[0] is cfunc else set()
    )
    for proto in _candidate_function_prototypes_8616(codegen):
        proto_args = _boundary_tuple_8616(getattr(proto, "args", ()) or ())
        if not proto_args:
            continue
        offset = 4
        for arg_type in proto_args:
            offsets.add(offset)
            offset += max(2, _type_size_bytes_8616(arg_type))
    if offsets:
        codegen._inertia_preserved_prototype_bp_stack_offsets_8616 = (cfunc, frozenset(offsets))
        codegen._inertia_stack_arg_offsets_from_prototype_count_8616 = max(
            int(getattr(codegen, "_inertia_stack_arg_offsets_from_prototype_count_8616", 0) or 0),
            len(offsets),
        )
    return offsets


@cython.ccall
def _candidate_functions_for_stack_facts_8616(
    codegen: StructuredCodegenValue,
    project: StructuredAstValue | None = None,
) -> tuple[StructuredAstValue, ...]:
    """Return deduplicated function owners available at the angr boundary."""
    candidate: object
    cfunc: object
    func_addr: object
    kb: object
    addr: object
    if project is None:
        project = getattr(codegen, "project", None)
    candidates = [
        candidate
        for candidate in iter((
            getattr(codegen, "_inertia_current_function_8616", None),
            getattr(codegen, "function", None),
            getattr(codegen, "_func", None),
            getattr(getattr(codegen, "cfunc", None), "function", None),
        ))
        if candidate is not None
    ]
    cfunc = getattr(codegen, "cfunc", None)
    func_addr = getattr(cfunc, "addr", None)
    kb = getattr(project, "kb", None) if project is not None else None
    if kb is not None and isinstance(func_addr, int):
        delta = int(getattr(project, "_inertia_original_linear_delta", 0) or 0)
        for addr in (func_addr, func_addr + delta):
            with contextlib.suppress(Exception):
                candidate = kb.functions.function(addr=addr, create=False)
                if candidate is not None:
                    candidates.append(candidate)
    deduped: list[StructuredAstValue] = []
    seen_ids: set[cython.longlong] = set()
    for candidate in candidates:
        if id(candidate) in seen_ids:
            continue
        seen_ids.add(id(candidate))
        deduped.append(candidate)
    return tuple(deduped)


def _bp_memory_operand_offsets_from_function_blocks_8616(codegen: StructuredCodegenValue) -> object:
    """Return BP-relative displacements from one cached scan of function blocks."""
    cached: object
    capstone: object
    cfunc: object
    disp: object
    mem: object
    block: object
    function: object
    insn: object
    operand: object
    functions = _candidate_functions_for_stack_facts_8616(codegen)
    cfunc = getattr(codegen, "cfunc", None)
    code_function_identity = id(cfunc)
    function_identities = tuple(id(function) for function in iter(functions))
    cached = getattr(codegen, "_inertia_bp_memory_operand_offset_cache_8616", None)
    if (
        isinstance(cached, _BpMemoryOperandOffsetCache8616)
        and operator.eq(cached.code_function_identity, code_function_identity)
        and operator.eq(cached.function_identities, function_identities)
    ):
        return set(cached.offsets)

    offsets: set[cython.longlong] = set()
    for function in functions:
        for block in getattr(function, "blocks", ()) or ():
            capstone = getattr(block, "capstone", None)
            for insn in getattr(capstone, "insns", ()) or ():
                for operand in getattr(insn, "operands", ()) or ():
                    if operator.ne(getattr(operand, "type", None), X86_OP_MEM):
                        continue
                    mem = getattr(operand, "mem", None)
                    if operator.ne(getattr(mem, "base", None), X86_REG_BP):
                        continue
                    disp = getattr(mem, "disp", None)
                    if isinstance(disp, int):
                        offsets.add(disp)
    codegen._inertia_bp_memory_operand_offset_cache_8616 = _BpMemoryOperandOffsetCache8616(
        code_function_identity=code_function_identity,
        function_identities=function_identities,
        offsets=frozenset(offsets),
    )
    if offsets:
        codegen._inertia_stack_bp_offsets_from_capstone_count_8616 = len(offsets)
    return offsets


@cython.ccall
def _stack_base_displacement_8616(node: StructuredAstValue) -> int | None:
    """Fold a ``stack_base [+/- const]`` expression into a displacement."""
    lhs: object
    rhs: object
    node = _strip_casts_8616(node)
    if _is_stack_base_placeholder_8616(node):
        return 0
    if isinstance(node, structured_c.CBinaryOp) and node.op in {"Add", "Sub"}:
        lhs = _stack_base_displacement_8616(node.lhs)
        rhs = _stack_base_displacement_8616(node.rhs)
        lhs_const = _constant_value_8616(node.lhs)
        rhs_const = _constant_value_8616(node.rhs)
        if lhs is not None and isinstance(rhs_const, int):
            return lhs + (rhs_const if node.op == "Add" else -rhs_const)
        if rhs is not None and isinstance(lhs_const, int) and node.op == "Add":
            return rhs + lhs_const
    return None


_STACK_BASE_CHILD_ATTRS_8616 = (
    "statements",
    "condition_and_nodes",
    "else_node",
    "lhs",
    "rhs",
    "operand",
    "variable",
    "index",
    "expr",
    "stmts",
    "init",
    "initializer",
    "iftrue",
    "iffalse",
    "iteration",
    "iterator",
    "body",
    "args",
    "operands",
)


@cython.ccall
def _push_stack_base_children_8616(node: StructuredAstValue, stack: object) -> None:
    """Push all structured-codegen child nodes for the displacement walk."""
    value: object
    attr: object
    item: object
    for attr in _STACK_BASE_CHILD_ATTRS_8616:
        if not hasattr(node, attr):
            continue
        try:
            value = getattr(node, attr)
        except Exception:
            continue
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            for item in reversed(tuple(value)):
                if isinstance(item, tuple):
                    stack.extend(reversed(item))
                else:
                    stack.append(item)
        else:
            stack.append(value)


@cython.ccall
def _record_stack_base_subexpr_displacements_8616(
    node: StructuredAstValue, displacements: object
) -> None:
    """Record displacements from indexed/dereferenced stack_base subexpressions."""
    if isinstance(node, structured_c.CIndexedVariable):
        base_disp = _stack_base_displacement_8616(node.variable)
        index_value = _constant_value_8616(node.index)
        if isinstance(base_disp, int) and isinstance(index_value, int):
            displacements.add(base_disp + index_value)

    if isinstance(node, structured_c.CUnaryOp) and node.op == "Dereference":
        disp = _stack_base_displacement_8616(node.operand)
        if isinstance(disp, int):
            displacements.add(disp)


@cython.ccall
def _iter_stack_base_displacements_8616(root: StructuredAstValue) -> tuple[cython.longlong, ...]:
    """Collect all ``stack_base`` displacement observations under a statement root."""
    node: object
    stack = [root]
    seen: set[cython.longlong] = set()
    displacements: set[cython.longlong] = set()
    while stack:
        node = stack.pop()
        if node is None:
            continue
        node_id = id(node)
        if node_id in seen:
            continue
        seen.add(node_id)

        disp = _stack_base_displacement_8616(node)
        if isinstance(disp, int):
            displacements.add(disp)
            # Consume the maximal stack_base expression. Recursing into its
            # children would add the bare stack_base as a separate zero-offset
            # observation and can make BP-bias evidence ambiguous.
            continue

        _record_stack_base_subexpr_displacements_8616(node, displacements)
        _push_stack_base_children_8616(node, stack)

    return tuple(sorted(displacements))


@cython.ccall
def _infer_bp_bias_from_multi_displacements_8616(
    displacements: object, known_offsets: object
) -> int | None:
    """Vote on one BP bias when two or more stack_base displacements exist."""
    disp: object
    offset: object
    best_bias = None
    best_score = 0
    tied = False
    for disp in displacements:
        for offset in known_offsets:
            bias = offset - disp
            score = len({candidate + bias for candidate in iter(displacements) if candidate + bias in known_offsets})
            if score > best_score:
                best_bias = bias
                best_score = score
                tied = False
            elif score == best_score and score > 0 and bias != best_bias:
                tied = True
    if isinstance(best_bias, int) and best_score >= 2 and not tied:
        return best_bias
    return None


@cython.ccall
def _infer_stack_base_bp_bias_8616(codegen: StructuredCodegenValue) -> int | None:
    """Infer a BP bias from one exact structured-C and stack-evidence snapshot."""
    root = codegen.cfunc.statements
    known_offsets = _known_bp_stack_offsets_8616(codegen)
    displacements = _iter_stack_base_displacements_8616(root)
    try:
        cached = codegen._inertia_stack_base_bp_bias_evidence_8616
    except AttributeError:
        cached = None
    if isinstance(cached, StackBaseBpBiasEvidence8616) and cached.matches(root, displacements, known_offsets):
        cached_bias = cached.inferred_bias
        return cached_bias if isinstance(cached_bias, int) else None

    inferred: int | None = None

    if len(displacements) >= 2 and known_offsets:
        inferred = _infer_bp_bias_from_multi_displacements_8616(displacements, known_offsets)
    elif len(displacements) == 1 and known_offsets:
        # Exact-entry BP-framed slices may expose only one stack_base-relative
        # argument load, e.g. entry-SP+2 == BP+4 after `push bp; mov bp, sp`.
        # Keep this single-observation bridge narrow: one ABI argument slot and
        # only the two proven BP-frame biases used elsewhere in this module.
        abi_offsets = _bp_stack_abi_argument_region_offsets_8616(known_offsets)
        if len(abi_offsets) == 1:
            bias = next(iter(abi_offsets)) - displacements[0]
            if bias in {0, 2}:
                inferred = bias

    codegen._inertia_stack_base_bp_bias_evidence_8616 = StackBaseBpBiasEvidence8616(
        statement_root=root,
        stack_base_displacements=displacements,
        known_bp_offsets=frozenset(known_offsets),
        inferred_bias=inferred,
    )
    if isinstance(inferred, int):
        codegen._inertia_stack_base_bp_bias_inferred_count_8616 = (
            int(getattr(codegen, "_inertia_stack_base_bp_bias_inferred_count_8616", 0) or 0) + 1
        )
        if len(displacements) == 1:
            codegen._inertia_stack_base_bp_bias_single_arg_inferred_count_8616 = (
                int(getattr(codegen, "_inertia_stack_base_bp_bias_single_arg_inferred_count_8616", 0) or 0) + 1
            )
    return inferred


@cython.ccall
def _stack_base_bp_bias_8616(node: StructuredAstValue, codegen: StructuredCodegenValue = None) -> int | None:
    node = _strip_casts_8616(node)
    if isinstance(node, structured_c.CFakeVariable) and getattr(node, "name", None) == "stack_base":
        active_bias = getattr(codegen, "_inertia_active_stack_base_bp_bias_8616", None) if codegen is not None else None
        if isinstance(active_bias, int):
            return active_bias
        inferred = _infer_stack_base_bp_bias_8616(codegen) if codegen is not None else None
        if isinstance(inferred, int):
            return inferred
        # angr's stack_base is the entry-SP placeholder. In BP-framed 16-bit
        # functions, `push bp; mov bp, sp` makes BP two bytes below entry SP.
        return 2 if _has_bp_stack_alias_evidence_8616(codegen) else None
    return None


@cython.ccall
def _is_stack_base_placeholder_8616(node: StructuredAstValue) -> cython.bint:
    node = _strip_casts_8616(node)
    return isinstance(node, structured_c.CFakeVariable) and getattr(node, "name", None) == "stack_base"


@cython.ccall
def _flatten_signed_terms_8616(
    node: StructuredAstValue,
    sign: cython.longlong = 1,
) -> object:
    return cast(tuple[tuple[int, Any], ...], _flatten_signed_terms_impl_8616(node, sign))


@cython.ccall
def _flatten_signed_terms_impl_8616(
    node: StructuredAstValue, sign: cython.longlong
) -> object:
    """Iteratively flatten Add/Sub trees into signed leaf terms."""
    current: object
    current_sign: object
    exiting: object
    terms: list[tuple[cython.longlong, StructuredAstValue]] = []
    # We use an explicit stack to avoid recursion depth crashes on very deep trees.
    # active path markers prevent infinite loops from cyclic expressions.
    pending: list[tuple[StructuredAstValue, cython.longlong, cython.bint]] = [(node, sign, False)]
    active: set[cython.longlong] = set()

    while pending:
        current, current_sign, exiting = pending.pop()
        current = _strip_casts_8616(current)
        if current is None:
            return None
        if exiting:
            if isinstance(current, int):
                active.discard(current)
            continue

        node_id = id(current)
        if node_id in active:
            return None
        if len(active) > 1024:
            return None

        if isinstance(current, structured_c.CBinaryOp) and current.op == "Add":
            active.add(node_id)
            pending.append((node_id, 0, True))
            pending.append((current.rhs, current_sign, False))
            pending.append((current.lhs, current_sign, False))
            continue
        if isinstance(current, structured_c.CBinaryOp) and current.op == "Sub":
            active.add(node_id)
            pending.append((node_id, 0, True))
            pending.append((current.rhs, -current_sign, False))
            pending.append((current.lhs, current_sign, False))
            continue

        terms.append((current_sign, current))
        if len(terms) > 4096:
            return None

    return tuple(terms)


@cython.ccall
def _linear_carrier_key_8616(term: StructuredAstValue) -> LinearGlobalCarrierKey8616 | None:
    """Return the stable carrier key for a vvar/tmp/ir term."""
    dirty: object
    name: object
    varid: object
    term = _strip_casts_8616(term)
    dirty = getattr(term, "dirty", None)
    if dirty is not None:
        varid = getattr(dirty, "varid", None)
        if isinstance(varid, int):
            return "name", f"vvar_{varid}"
        name = getattr(dirty, "name", None)
        if isinstance(name, str) and name.startswith(("vvar_", "tmp_", "ir_")):
            return "name", name
    if not isinstance(term, structured_c.CVariable):
        return None
    variable = term.variable
    name = term.name or getattr(variable, "name", None)
    if isinstance(name, str) and name.startswith(("vvar_", "tmp_", "ir_")):
        return "name", name
    return None


@cython.ccall
def _global_displacement_known_8616(codegen: StructuredCodegenValue, displacement: cython.longlong) -> cython.bint:
    variables_in_use: object
    variable: object
    variables_in_use = getattr(getattr(codegen, "cfunc", None), "variables_in_use", None)
    if not isinstance(variables_in_use, dict):
        return False
    addr = displacement & 0xFFFF
    global_name = f"g_{addr:04X}"
    for variable in variables_in_use:
        variable_addr = _sim_variable_global_address_8616(variable)
        if variable_addr == addr:
            return True
        if isinstance(variable, SimVariable) and operator.eq(getattr(variable, "name", None), global_name):
            return True
    return False


def _global_size_from_displacement_8616(codegen: StructuredCodegenValue, displacement: cython.longlong) -> int | None:
    def _impl() -> StructuredAstValue:
        declared: object
        variables_in_use: object
        variable: object
        variables_in_use = getattr(getattr(codegen, "cfunc", None), "variables_in_use", None)
        if not isinstance(variables_in_use, dict):
            return None
        addr = displacement & 0xFFFF
        global_name = f"g_{addr:04X}"
        for variable in variables_in_use:
            if isinstance(variable, SimMemoryVariable) and operator.eq(getattr(variable, "addr", None), addr):
                size = variable.size
                if isinstance(size, int) and size > 0:
                    return size
            if isinstance(variable, SimVariable) and operator.eq(getattr(variable, "name", None), global_name):
                cvar = variables_in_use[variable]
                declared = getattr(cvar, "variable", None)
                if isinstance(declared, SimMemoryVariable):
                    size = declared.size
                    if isinstance(size, int) and size > 0:
                        return size
                size = getattr(declared, "size", None) if declared is not None else None
                if isinstance(size, int) and size > 0:
                    return size
        return None

    return cast(int | None, _impl())


@cython.ccall
def _cvar_has_array_type_8616(cvar: StructuredAstValue) -> cython.bint:
    type_name = type(getattr(cvar, "variable_type", None)).__name__
    return "Array" in type_name


def _iter_structured_c_nodes_8616(root: StructuredAstValue) -> Iterator[StructuredAstValue]:
    """Yield every structured-C node through the shared angr-boundary walker."""
    node: object
    for node in _iter_c_nodes_deep_8616(root):
        yield cast(StructuredAstValue, node)


def _direct_stack_move_fallback_decision_8616(root: StructuredAstValue) -> DirectStackMoveFallbackDecision8616:
    control_types = _boundary_tuple_8616(
        candidate
        for candidate in iter((
            getattr(structured_c, "CIfElse", None),
            getattr(structured_c, "CIfBreak", None),
            getattr(structured_c, "CForLoop", None),
            getattr(structured_c, "CWhileLoop", None),
            getattr(structured_c, "CDoWhileLoop", None),
        ))
        if isinstance(candidate, type)
    )
    if control_types and any(isinstance(node, control_types) for node in builtins.iter(_iter_structured_c_nodes_8616(root))):
        return DirectStackMoveFallbackDecision8616.REFUSE_STRUCTURED_CONTROL_SCOPE
    return DirectStackMoveFallbackDecision8616.SAFE_TO_INSERT


def _same_variable_storage_8616(lhs: StructuredAstValue, rhs: StructuredAstValue) -> cython.bint:
    def _impl() -> StructuredAstValue:
        lhs_var: object
        rhs_var: object
        if not isinstance(lhs, structured_c.CVariable) or not isinstance(rhs, structured_c.CVariable):
            return False
        lhs_var = getattr(lhs, "variable", None)
        rhs_var = getattr(rhs, "variable", None)
        if lhs_var is rhs_var:
            return True
        lhs_name = getattr(lhs, "name", None) or getattr(lhs_var, "name", None)
        rhs_name = getattr(rhs, "name", None) or getattr(rhs_var, "name", None)
        if isinstance(lhs_name, str) and lhs_name and lhs_name == rhs_name:
            return True
        return (
            isinstance(lhs_var, SimRegisterVariable)
            and isinstance(rhs_var, SimRegisterVariable)
            and operator.eq(getattr(lhs_var, "reg", None), getattr(rhs_var, "reg", None))
            and operator.eq(getattr(lhs_var, "size", None), getattr(rhs_var, "size", None))
        )

    return bool(_impl())


# ── Precomputed maps (built once per lowering pass) ──


@cython.ccall
def _record_assignment_key_8616(
    key_map: object,
    multi: object,
    first_map: object,
    key: StructuredAstValue,
    rhs: StructuredAstValue,
) -> None:
    """Record one key→rhs binding, marking repeats in the multi set."""
    if first_map is not None and key not in first_map:
        first_map[key] = rhs
    if key in key_map:
        multi.add(key)
        key_map[key] = None
    elif key not in multi:
        key_map[key] = rhs


@cython.ccall
def _record_cvar_lhs_8616(
    lhs: structured_c.CVariable,
    rhs: StructuredAstValue,
    var_id_map: object,
    name_map: object,
    reg_map: object,
    multi_var: object,
    multi_name: object,
    multi_reg: object,
    first_name_map: object,
    first_reg_map: object,
) -> None:
    """Record a CVariable lhs under its variable id, name, and register keys."""
    var: object
    var_id: object
    var = lhs.variable
    var_id = id(var) if var is not None else None
    if var_id is not None:
        _record_assignment_key_8616(var_id_map, multi_var, None, var_id, rhs)
    name = lhs.name or getattr(var, "name", None)
    if isinstance(name, str) and name:
        _record_assignment_key_8616(name_map, multi_name, first_name_map, name, rhs)
    if isinstance(var, SimRegisterVariable):
        reg = var.reg
        size = var.size
        if isinstance(reg, int) and isinstance(size, int):
            _record_assignment_key_8616(reg_map, multi_reg, first_reg_map, (reg, size), rhs)


@cython.ccall
def _infer_carrier_delta_8616(constants: object, offsets: object) -> int | None:
    """Vote on one carrier delta that maps all constants onto known offsets."""
    const: object
    offset: object
    if len(constants) < 2 or len(offsets) < 2:
        return None
    best_delta: int | None = None
    best_score = 0
    tied = False
    for const in constants:
        for offset in offsets:
            delta = offset - const
            score = len({candidate for candidate in iter(constants) if candidate + delta in offsets})
            if score > best_score:
                best_delta = delta
                best_score = score
                tied = False
            elif score == best_score and score > 0 and delta != best_delta:
                tied = True
    if isinstance(best_delta, int) and operator.eq(best_score, len(constants)) and best_score >= 2 and not tied:
        return best_delta
    return None


@cython.ccall
def _infer_varid_carrier_delta_8616(
    codegen: StructuredCodegenValue,
    constants: object,
    strong_arg_offsets: object,
    abi_arg_region_offsets: object,
    known_offsets: object,
) -> int | None:
    """Infer one vvar's carrier delta, preferring stronger offset evidence."""
    strong_delta = _infer_carrier_delta_8616(constants, strong_arg_offsets)
    if isinstance(strong_delta, int):
        codegen._inertia_stack_carrier_delta_inferred_from_arg_offsets_count_8616 = (
            int(getattr(codegen, "_inertia_stack_carrier_delta_inferred_from_arg_offsets_count_8616", 0) or 0) + 1
        )
        return strong_delta
    abi_arg_region_delta = _infer_carrier_delta_8616(constants, abi_arg_region_offsets)
    if isinstance(abi_arg_region_delta, int):
        codegen._inertia_stack_carrier_delta_inferred_from_abi_arg_region_count_8616 = (
            int(getattr(codegen, "_inertia_stack_carrier_delta_inferred_from_abi_arg_region_count_8616", 0) or 0)
            + 1
        )
        return abi_arg_region_delta
    return _infer_carrier_delta_8616(constants, known_offsets)
