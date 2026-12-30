# cython: language_level=3, infer_types=True
"""Layer: Tail Validation.

Responsibility: fingerprint recovered calls, expressions, locations, and control effects for comparison.
Forbidden: semantic recovery from source, COD, assembly, or rendered C text.
Dynamic boundary: attribute access is limited to third-party angr structured-C
nodes, codegen objects, and compatibility objects exposed by the decompiler.

Package ownership contract (canonical inertia/validation package):
Layer: Validation.
Owns canonical equivalence checking and validation diagnostics.
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof.
"""


from __future__ import annotations

import builtins
import contextlib
import contextvars
import copy
import logging
import operator
import os
import re
import sys
import typing
from collections.abc import Callable, Iterator, Mapping, MutableMapping
from enum import Enum
from typing import Any, cast

import cython
from angr.analyses.decompiler.structured_codegen.c import (
    CITE,
    CAssignment,
    CBinaryOp,
    CConstant,
    CDirtyExpression,
    CExpression,
    CFunctionCall,
    CIndexedVariable,
    CStatements,
    CTypeCast,
    CUnaryOp,
    CVariable,
    CVariableField,
)
from angr.sim_type import SimType, SimTypeChar, SimTypePointer, SimTypeShort
from angr.sim_variable import SimMemoryVariable, SimRegisterVariable, SimStackVariable, SimTemporaryVariable

from inertia.alias.stack_pointer_alias_map import (
    StackPointerAliasResult8616,
    compute_stack_pointer_aliases_8616,
    read_stack_pointer_alias_map_8616,
    write_stack_pointer_alias_map_8616,
)
from inertia.lowering.gp_register_state import runtime_gp_name_for_variable_8616
from inertia.lowering.near_pointer_type import SimTypeNearPointer16_8616
from inertia.lowering.segment_register_state import runtime_segment_name_for_variable_8616
from inertia.lowering.segmented_global_loads import IndexedSegmentedGlobalStoreEvidence8616
from inertia.lowering.semantic_cast import CSemanticCast8616
from inertia.lowering.stack_function_coordinates import (
    c_function_argument_machine_bp_offset_8616,
)
from inertia.lowering.stack_variable_binding import StackVariableBinding
from inertia.lowering.stack_variable_coordinates import machine_bp_offset_for_stack_variable_8616
from inertia.lowering.structured_intrinsics import lower_structured_insert_call_8616
from inertia.postprocess.decompiler_postprocess_utils import (
    _match_bp_stack_dereference_8616,
    _match_segmented_dereference_8616,
    _same_c_expression_8616,
    _stack_bp_displacement_8616,
    _structured_codegen_node_8616,
)
from inertia.semantics.call_target_identity import normalize_x86_16_call_target_addr_8616
from inertia.semantics.callee_name_normalization import normalize_callee_name_8616
from inertia.semantics.callsite_summary import (
    CallsiteSummary8616,
)
from inertia.semantics.callsite_summary import (
    summarize_x86_16_callsite as _summarize_x86_16_callsite_fallback,
)
from inertia.validation.gp_capture_values import resolve_gp_capture_constant_8616
from inertia.validation.typed_constant_values import fold_typed_constant_binary_8616

from .validation_additive_terms import flatten_additive_terms_8616 as _flatten_additive_terms_8616
from .validation_aggregate_storage import aggregate_field_storage_8616
from .validation_stack_projection import proven_stack_projection_fingerprint_8616

__all__ = [
    "TAIL_VALIDATION_FINGERPRINT_VERSION",
    "_bool_projection_fingerprint",
    "_c_constant_int_value",
    "_expr_fingerprint",
    "_extract_same_zero_compare_expr_8616",
    "_extract_zero_flag_source_expr_8616",
    "_function_for_call_context_8616",
    "_indexed_global_write_location_fingerprints_8616",
    "_is_structured_c_intrinsic_call_8616",
    "_location_fingerprint",
    "_lookup_function_for_call_context_8616",
    "_normalize_zero_flag_comparison_8616",
    "_register_name",
    "_wrap_not_fingerprint",
    "build_x86_16_contextual_call_fingerprints",
]


TAIL_VALIDATION_FINGERPRINT_VERSION: cython.longlong = 42
_SUB_TARGET_RE = re.compile(r"^(?:sub_|0x)(?P<addr>[0-9a-fA-F]+)$")
log: logging.Logger = logging.getLogger(__name__)
_EXPR_FINGERPRINT_CACHE_LIMIT_8616 = 500000
_TEMPORARY_FINGERPRINT_NODES_8616: contextvars.ContextVar[dict[int, object] | None] = (
    contextvars.ContextVar("temporary_fingerprint_nodes_8616", default=None)
)
_ExprFingerprintCacheKey8616 = tuple[object, int, str]


@cython.ccall
def _dynamic_tail_validation_getattr_8616(obj: object, name: object, default: object = None) -> Any:
    """Read an attribute across the dynamic angr structured-C/codegen boundary."""
    return builtins.getattr(obj, name, default)


class TailValidationStructuredIntrinsic8616(Enum):
    """Structured-codegen value intrinsics that are not observable helper calls."""

    INSERT = "INSERT"


@cython.ccall
def _structured_c_intrinsic_kind_8616(node: object) -> TailValidationStructuredIntrinsic8616 | None:
    candidate: object
    if not isinstance(node, CFunctionCall):
        return None
    candidates = (
        _dynamic_tail_validation_getattr_8616(node, "callee_target", None),
        _dynamic_tail_validation_getattr_8616(node, "callee", None),
        _dynamic_tail_validation_getattr_8616(_dynamic_tail_validation_getattr_8616(node, "callee_func", None), "name", None),
    )
    for candidate in candidates:
        name = _dynamic_tail_validation_getattr_8616(candidate, "name", candidate)
        if not isinstance(name, str) or not name:
            continue
        normalized = name.rsplit(".", 1)[-1].lstrip("_")
        if operator.eq(normalized, TailValidationStructuredIntrinsic8616.INSERT.value):
            return TailValidationStructuredIntrinsic8616.INSERT
    return None


@cython.ccall
def _is_structured_c_intrinsic_call_8616(node: object) -> cython.bint:
    return _structured_c_intrinsic_kind_8616(node) is not None


@cython.ccall
def _expr_fingerprint_cache_8616(
    project: Any,
) -> object:
    """Return the bounded expression fingerprint cache at the angr boundary."""
    cache = _dynamic_tail_validation_getattr_8616(project, "_inertia_tail_validation_expr_fingerprint_cache_8616", None)
    if not isinstance(cache, dict) or len(cache) > _EXPR_FINGERPRINT_CACHE_LIMIT_8616:
        cache = {}
        with contextlib.suppress(Exception):
            typing.cast(typing.Any, project)._inertia_tail_validation_expr_fingerprint_cache_8616 = cache
            typing.cast(typing.Any, project)._inertia_tail_validation_expr_fingerprint_cache_nodes_8616 = {}
    return cache


@cython.ccall
def _expr_fingerprint_cache_nodes_8616(
    project: Any,
) -> object:
    """Retain cached AST nodes so Python cannot reuse their identity keys."""
    nodes = _dynamic_tail_validation_getattr_8616(
        project,
        "_inertia_tail_validation_expr_fingerprint_cache_nodes_8616",
        None,
    )
    if not isinstance(nodes, dict) or len(nodes) > _EXPR_FINGERPRINT_CACHE_LIMIT_8616:
        nodes = {}
        with contextlib.suppress(Exception):
            typing.cast(
                typing.Any,
                project,
            )._inertia_tail_validation_expr_fingerprint_cache_nodes_8616 = nodes
    return nodes


def _first_codegen_8616(*nodes: Any) -> object | None:
    codegen: object
    node: object
    for node in nodes:
        codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
        if codegen is not None:
            return cast(object | None, codegen)
    return None


@cython.ccall
def _remember_temporary_fingerprint_node_8616(node: object) -> None:
    """Retain a temporary AST node within the current fingerprint operation."""
    temporary_nodes: object

    temporary_nodes = _TEMPORARY_FINGERPRINT_NODES_8616.get()
    if temporary_nodes is not None:
        temporary_nodes[id(node)] = node


@cython.ccall
def _safe_rebuild_binary_8616(op: object, lhs: object, rhs: object, template: object) -> object:
    """Project simplified children without rerunning angr type inference."""
    if lhs is _dynamic_tail_validation_getattr_8616(template, "lhs", None) and rhs is _dynamic_tail_validation_getattr_8616(template, "rhs", None):
        return template
    if not isinstance(template, CBinaryOp):
        return template
    try:
        rebuilt = copy.copy(template)
        rebuilt.op = op
        rebuilt.lhs = lhs
        rebuilt.rhs = rhs
    except (AttributeError, TypeError, ValueError):
        return template
    _remember_temporary_fingerprint_node_8616(rebuilt)
    return rebuilt


@cython.ccall
def _safe_rebuild_unary_8616(op: object, operand: object, template: object) -> object:
    codegen: object
    if operand is _dynamic_tail_validation_getattr_8616(template, "operand", None):
        return template
    codegen = _first_codegen_8616(template, operand)
    if codegen is None or not isinstance(operand, CExpression):
        return template
    rebuilt = CUnaryOp(op, operand, codegen=codegen)
    _remember_temporary_fingerprint_node_8616(rebuilt)
    return rebuilt


@cython.ccall
def _segment_linear_lowering_allowed(node: Any, segment_reg: object, project: Any = None) -> cython.bint:
    entry: object
    owner: object
    codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
    for owner in (codegen, project):
        lowering = _dynamic_tail_validation_getattr_8616(owner, "_inertia_segmented_memory_lowering", None)
        if not isinstance(lowering, dict):
            continue
        entry = lowering.get(segment_reg.upper())
        if isinstance(entry, dict) and bool(entry.get("allow_linear_lowering", False)):
            return True
    return False


@cython.ccall
def _register_name(project: object, reg_offset: cython.longlong, size_bytes: int | None = None) -> object:
    """Return the exact overlapping register name when width is available."""
    arch = _dynamic_tail_validation_getattr_8616(project, "arch", None)
    translate = _dynamic_tail_validation_getattr_8616(arch, "translate_register_name", None)
    if callable(translate) and isinstance(size_bytes, int) and size_bytes > 0:
        try:
            exact_name = translate(reg_offset, size_bytes)
        except (KeyError, TypeError, ValueError):
            exact_name = None
        if isinstance(exact_name, str):
            return exact_name
    register_names = _dynamic_tail_validation_getattr_8616(arch, "register_names", {})
    name = register_names.get(reg_offset) if isinstance(register_names, Mapping) else None
    return name if isinstance(name, str) else f"reg@{reg_offset}"


@cython.ccall
def _dirty_attr_8616(obj: Any, attr: object) -> Any:
    try:
        return _dynamic_tail_validation_getattr_8616(obj, attr, None)
    except (AttributeError, TypeError, ValueError):
        return None


def _dirty_register_fingerprint_8616(node: Any, project: Any) -> object:
    dirty: object
    attr: object
    dirty = _dynamic_tail_validation_getattr_8616(node, "dirty", None)
    if dirty is None:
        return None
    reg_offset = None
    for attr in ("reg_offset", "reg", "variable_offset"):
        value = _dirty_attr_8616(dirty, attr)
        if isinstance(value, int):
            reg_offset = value
            break
    if not isinstance(reg_offset, int):
        return None
    bits = _dirty_attr_8616(dirty, "bits")
    size = _dirty_attr_8616(dirty, "size")
    size_bytes = int(bits // 8) if isinstance(bits, int) and bits > 0 else int(size) if isinstance(size, int) else None
    registers = _dynamic_tail_validation_getattr_8616(_dynamic_tail_validation_getattr_8616(project, "arch", None), "registers", None)
    if isinstance(registers, dict) and isinstance(size_bytes, int) and size_bytes > 0:
        exact_names = sorted(
            name
            for name, reg_info in builtins.iter(registers.items())
            if (
                isinstance(name, str)
                and isinstance(reg_info, tuple)
                and len(reg_info) >= 2
                and operator.eq(reg_info[0], reg_offset)
                and operator.eq(reg_info[1], size_bytes)
            )
        )
        if exact_names:
            canonical_name = _register_name(project, reg_offset, size_bytes)
            return f"reg:{canonical_name if canonical_name in exact_names else exact_names[0]}"
    register_names = _dynamic_tail_validation_getattr_8616(_dynamic_tail_validation_getattr_8616(project, "arch", None), "register_names", None)
    if not isinstance(register_names, dict) or reg_offset not in register_names:
        return None
    return f"reg:{_register_name(project, reg_offset)}"


@cython.ccall
def _c_constant_int_value(node: object) -> int | None:
    value = _dynamic_tail_validation_getattr_8616(node, "value", None) if isinstance(node, CConstant) else None
    if isinstance(value, int):
        return value
    return None


@cython.ccall
def _constant_type_8616(node: object) -> SimType:
    """Return a concrete C constant type for synthetic fingerprint-only nodes."""
    type_ = _dynamic_tail_validation_getattr_8616(node, "type", None)
    return type_ if isinstance(type_, SimType) else SimTypeShort(False)


@cython.ccall
def _tail_validation_stack_alias_refusal_stats_8616(codegen: Any) -> object:
    stats = _dynamic_tail_validation_getattr_8616(codegen, "_inertia_tail_validation_stack_alias_refusals", None)
    if not isinstance(stats, dict):
        stats = {}
        codegen._inertia_tail_validation_stack_alias_refusals = stats
    return stats


@cython.ccall
def _record_stack_alias_refusal_8616(codegen: object, reason: object) -> None:
    if codegen is None or not isinstance(reason, str) or not reason:
        return
    stats = _tail_validation_stack_alias_refusal_stats_8616(codegen)
    stats[reason] = int(stats.get(reason, 0) or 0) + 1


@cython.ccall
def _stack_slot_fingerprint_from_slot_8616(offset: cython.longlong, size: int | None = None) -> str:
    size_text = f":size{size}" if isinstance(size, int) and size > 0 else ""
    return f"stack_slot:SS:BP{offset:+#x}{size_text}"


@cython.ccall
def _source_arg_fingerprint_from_slot_8616(name: object, offset: cython.longlong, size: int | None = None) -> str:
    size_text = f":size{size}" if isinstance(size, int) and size > 0 else ""
    return f"stack_arg:{name}{size_text}:bp{offset:+#x}"


@cython.ccall
def _type_size_bytes_8616(type_: Any, *, default: cython.longlong = 2) -> cython.longlong:
    try:
        bits = _dynamic_tail_validation_getattr_8616(type_, "size", None)
    except ValueError:
        bits = None
    if isinstance(bits, int) and bits > 0:
        return max(1, (bits + 7) // 8)
    return default


@cython.ccall
def _target_abi_type_size_bytes_8616(type_: Any, project: Any, *, default: cython.longlong = 2) -> cython.longlong:
    arch_name = _dynamic_tail_validation_getattr_8616(_dynamic_tail_validation_getattr_8616(project, "arch", None), "name", None)
    if arch_name == "86_16":
        type_name = type(type_).__name__
        if type_name in {"SimTypeChar", "SimTypeNum"}:
            return 1
        if type_name in {"SimTypeShort", "SimTypeInt", "SimTypeBool"}:
            return 2
        if type_name == "SimTypeLong":
            return 4
        if type_name == "SimTypeLongLong":
            return 8
        if type_name == "SimTypePointer":
            return 2
    return _type_size_bytes_8616(type_, default=default)


def _source_arg_names_by_offset_8616(function: object) -> object:
    arg_name: object
    arg_type: object
    prototype = _dynamic_tail_validation_getattr_8616(function, "prototype", None) if function is not None else None
    arg_names = tuple(arg_name for arg_name in iter(_dynamic_tail_validation_getattr_8616(prototype, "arg_names", ()) or ()) if isinstance(arg_name, str))
    arg_types = tuple(_dynamic_tail_validation_getattr_8616(prototype, "args", ()) or ())
    if not arg_names or operator.ne(len(arg_names), len(arg_types)):
        return {}
    offset = 4
    names_by_offset: dict[cython.longlong, str] = {}
    for arg_name, arg_type in zip(arg_names, arg_types, strict=False):
        names_by_offset[offset] = arg_name
        offset += max(2, _type_size_bytes_8616(arg_type))
    return names_by_offset


def _source_arg_sizes_by_offset_8616(function: object, project: Any) -> object:
    _arg_name: object
    arg_type: object
    prototype = _dynamic_tail_validation_getattr_8616(function, "prototype", None) if function is not None else None
    arg_names = tuple(arg_name for arg_name in iter(_dynamic_tail_validation_getattr_8616(prototype, "arg_names", ()) or ()) if isinstance(arg_name, str))
    arg_types = tuple(_dynamic_tail_validation_getattr_8616(prototype, "args", ()) or ())
    if not arg_names or operator.ne(len(arg_names), len(arg_types)):
        return {}
    offset = 4
    sizes_by_offset: dict[cython.longlong, cython.longlong] = {}
    for _arg_name, arg_type in zip(arg_names, arg_types, strict=False):
        size = _target_abi_type_size_bytes_8616(arg_type, project)
        sizes_by_offset[offset] = size
        offset += max(2, size)
    return sizes_by_offset


@cython.ccall
def _cfunc_source_arg_names_by_offset_8616(cfunc: object, codegen: object | None = None) -> object:
    """Map argument labels in machine BP coordinates, never rendered offsets."""
    arg: object
    names_by_offset: dict[cython.longlong, str] = {}
    for arg in tuple(_dynamic_tail_validation_getattr_8616(cfunc, "arg_list", ()) or ()):
        if not isinstance(arg, CVariable):
            continue
        variable = _dynamic_tail_validation_getattr_8616(arg, "variable", None)
        if not isinstance(variable, SimStackVariable) or _dynamic_tail_validation_getattr_8616(variable, "base", None) != "bp":
            continue
        offset = machine_bp_offset_for_stack_variable_8616(codegen if codegen is not None else arg.codegen, variable)
        if not isinstance(offset, int) or offset <= 0:
            continue
        name = _dynamic_tail_validation_getattr_8616(arg, "name", None) or _dynamic_tail_validation_getattr_8616(variable, "name", None)
        if not isinstance(name, str) or not name or _stack_name_is_generic_for_validation_8616(name):
            continue
        names_by_offset[offset] = name
    return names_by_offset


@cython.ccall
def _cfunc_source_arg_sizes_by_offset_8616(cfunc: object, codegen: object | None = None) -> object:
    """Map storage widths using the same projected identity as argument labels."""
    arg: object
    sizes_by_offset: dict[cython.longlong, cython.longlong] = {}
    for arg in tuple(_dynamic_tail_validation_getattr_8616(cfunc, "arg_list", ()) or ()):
        if not isinstance(arg, CVariable):
            continue
        variable = _dynamic_tail_validation_getattr_8616(arg, "variable", None)
        if not isinstance(variable, SimStackVariable) or _dynamic_tail_validation_getattr_8616(variable, "base", None) != "bp":
            continue
        offset = machine_bp_offset_for_stack_variable_8616(codegen if codegen is not None else arg.codegen, variable)
        size = _dynamic_tail_validation_getattr_8616(variable, "size", None)
        if isinstance(offset, int) and offset > 0 and isinstance(size, int) and size > 0:
            sizes_by_offset[offset] = size
    return sizes_by_offset


@cython.ccall
def _source_arg_match_by_offset_8616(
    function: object,
    project: object,
    offset: cython.longlong,
    *,
    size: int | None,
) -> object:
    source_name: object
    source_size: object
    source_names_by_offset = _source_arg_names_by_offset_8616(function)
    source_sizes_by_offset = _source_arg_sizes_by_offset_8616(function, project)
    source_name = source_names_by_offset.get(offset)
    if isinstance(source_name, str) and source_name:
        return source_name, offset, source_sizes_by_offset.get(offset, size)
    if len(source_names_by_offset) != 1:
        return None
    [(only_offset, only_name)] = source_names_by_offset.items()
    source_size = source_sizes_by_offset.get(only_offset)
    if not isinstance(only_name, str) or not only_name:
        return None
    if isinstance(size, int) and isinstance(source_size, int) and operator.ne(size, source_size):
        return None
    # Some MSC switch-helper lowering snapshots expose the sole source argument
    # through a transient positive-BP helper slot. In one-argument functions the
    # source prototype gives a stronger storage identity than that helper slot.
    return only_name, only_offset, source_size if isinstance(source_size, int) else size


@cython.ccall
def _source_arg_location_fingerprint_8616(node: Any, project: Any) -> object:
    context: object
    slot: object
    context = _source_arg_cfunc_context_8616(node, project)
    if context is None:
        return None
    codegen, cfunc, func_addr = context
    variable = _dynamic_tail_validation_getattr_8616(node, "variable", None)
    if not isinstance(variable, SimStackVariable) or _dynamic_tail_validation_getattr_8616(variable, "base", None) != "bp":
        return None
    offset = machine_bp_offset_for_stack_variable_8616(codegen, variable)
    if not isinstance(offset, int) or offset <= 0:
        return None
    name = _dynamic_tail_validation_getattr_8616(node, "name", None) or _dynamic_tail_validation_getattr_8616(variable, "name", None)
    if not isinstance(name, str) or not name:
        return None
    function = _lookup_function_for_call_context_8616(project, func_addr)
    variable_size = _dynamic_tail_validation_getattr_8616(variable, "size", None)
    raw_offset = _dynamic_tail_validation_getattr_8616(variable, "offset", None)
    cfunc_abi_offset = (
        c_function_argument_machine_bp_offset_8616(cfunc, raw_offset, variable_size)
        if isinstance(raw_offset, int)
        else None
    )
    if isinstance(cfunc_abi_offset, int):
        offset = cfunc_abi_offset
    slot = _resolve_source_arg_slot_8616(
        function, project, cfunc, codegen, offset, variable_size, cfunc_abi_offset
    )
    if slot is None:
        return None
    source_name, size = slot
    return _source_arg_fingerprint_from_slot_8616(source_name, offset, size)


@cython.ccall
def _source_arg_cfunc_context_8616(node: Any, project: Any) -> object:
    """Resolve the codegen/cfunc/func-addr context for a source arg node."""
    cfunc: object
    codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
    active_codegen = _dynamic_tail_validation_getattr_8616(project, "_inertia_tail_validation_active_codegen", None)
    cfunc = _dynamic_tail_validation_getattr_8616(codegen, "cfunc", None)
    if cfunc is None:
        codegen = active_codegen
        cfunc = _dynamic_tail_validation_getattr_8616(codegen, "cfunc", None)
    func_addr = _dynamic_tail_validation_getattr_8616(cfunc, "addr", None)
    if not isinstance(func_addr, int):
        codegen = active_codegen
        cfunc = _dynamic_tail_validation_getattr_8616(codegen, "cfunc", None)
        func_addr = _dynamic_tail_validation_getattr_8616(cfunc, "addr", None)
    active_cfunc = _dynamic_tail_validation_getattr_8616(active_codegen, "cfunc", None)
    active_func_addr = _dynamic_tail_validation_getattr_8616(active_cfunc, "addr", None)
    if isinstance(active_func_addr, int) and active_func_addr == func_addr:
        codegen = active_codegen
        cfunc = active_cfunc
    if not isinstance(func_addr, int):
        return None
    return codegen, cfunc, func_addr


@cython.ccall
def _resolve_source_arg_slot_8616(
    function: Any,
    project: Any,
    cfunc: Any,
    codegen: Any,
    offset: cython.longlong,
    variable_size: Any,
    cfunc_abi_offset: Any,
) -> object:
    """Resolve the source arg name and size for a machine bp offset."""
    size: object
    source_name: object
    source_size: object
    source_names_by_offset = _source_arg_names_by_offset_8616(function)
    source_name = source_names_by_offset.get(offset)
    if isinstance(source_name, str) and source_name:
        source_size = _source_arg_sizes_by_offset_8616(function, project).get(offset, variable_size)
        return source_name, source_size if isinstance(source_size, int) and source_size > 0 else None
    if isinstance(cfunc_abi_offset, int):
        return f"arg_{offset:x}", variable_size if isinstance(variable_size, int) and variable_size > 0 else None
    source_name = _cfunc_source_arg_names_by_offset_8616(cfunc, codegen).get(offset)
    if not isinstance(source_name, str) or not source_name:
        return None
    size = _cfunc_source_arg_sizes_by_offset_8616(cfunc, codegen).get(offset, variable_size)
    return source_name, size if isinstance(size, int) and size > 0 else None


def _lookup_widened_carrier_proof_8616(value: Any, codegen: Any) -> Any:
    def _impl() -> Any:
        key: object
        variable: object
        mapping = _dynamic_tail_validation_getattr_8616(codegen, "_inertia_tail_validation_widened_carriers", None)
        if not isinstance(mapping, dict):
            return None
        variable = _dynamic_tail_validation_getattr_8616(value, "variable", None)
        name = _dynamic_tail_validation_getattr_8616(value, "name", None) or _dynamic_tail_validation_getattr_8616(variable, "name", None)
        size = _dynamic_tail_validation_getattr_8616(variable, "size", None)
        offset = _dynamic_tail_validation_getattr_8616(variable, "offset", None)
        keys = [
            id(value),
            id(variable) if variable is not None else None,
            name,
            (name, size) if isinstance(name, str) and isinstance(size, int) else None,
            (offset, size) if isinstance(offset, int) and isinstance(size, int) else None,
        ]
        for key in keys:
            if key is not None and key in mapping:
                return mapping[key]
        return None

    return _impl()


def _candidate_widened_keys_8616(value: Any) -> tuple[object, ...]:
    variable: object
    variable = _dynamic_tail_validation_getattr_8616(value, "variable", None)
    name = _dynamic_tail_validation_getattr_8616(value, "name", None) or _dynamic_tail_validation_getattr_8616(variable, "name", None)
    size = _dynamic_tail_validation_getattr_8616(variable, "size", None)
    offset = _dynamic_tail_validation_getattr_8616(variable, "offset", None)
    return tuple(
        key
        for key in iter((
            id(value),
            id(variable) if variable is not None else None,
            name,
            (name, size) if isinstance(name, str) and isinstance(size, int) else None,
            (offset, size) if isinstance(offset, int) and isinstance(size, int) else None,
        ))
        if key is not None
    )


def _widened_carrier_slot_fingerprint_8616(
    var_name: object,
    *,
    value: object = None,
    variable: object = None,
    codegen: object,
) -> object:
    carrier_size: object
    offset: object
    proof: object
    size: object
    proof = _lookup_widened_carrier_proof_8616(value, codegen) if value is not None else None
    if proof is None and isinstance(var_name, str):
        mapping = _dynamic_tail_validation_getattr_8616(codegen, "_inertia_tail_validation_widened_carriers", None)
        if isinstance(mapping, dict):
            proof = mapping.get(var_name)
    if proof is None:
        return _first_assignment_stack_slot_fingerprint_8616(value, variable, codegen)
    if not isinstance(proof, dict):
        _record_stack_alias_refusal_8616(codegen, "carrier_no_recurrence_proof")
        return None
    offset = proof.get("offset")
    size = proof.get("size")
    carrier_size = proof.get("carrier_size")
    if not isinstance(offset, int):
        _record_stack_alias_refusal_8616(codegen, "carrier_no_stable_slot")
        return None
    if not isinstance(size, int):
        _record_stack_alias_refusal_8616(codegen, "carrier_no_materialized_local")
        return None
    if isinstance(carrier_size, int) and size <= carrier_size:
        _record_stack_alias_refusal_8616(codegen, "carrier_width_not_widened")
        return None
    return _stack_slot_fingerprint_from_slot_8616(offset, size)


@cython.ccall
def _first_assignment_stack_slot_fingerprint_8616(value: object, variable: object, codegen: object) -> object:
    """Return a widened stack slot when a generic carrier is first assigned from one."""
    assignment_maps: object

    if not isinstance(value, CVariable) or not isinstance(variable, SimStackVariable):
        return None
    name = _dynamic_tail_validation_getattr_8616(value, "name", None) or _dynamic_tail_validation_getattr_8616(variable, "name", None)
    if not _stack_name_is_generic_for_validation_8616(name):
        return None
    assignment_maps = _validation_assignment_maps_8616(codegen)
    if assignment_maps is None:
        return None
    _var_id_map, _name_map, _reg_map, first_name_map, _first_reg_map = assignment_maps
    rhs = first_name_map.get(name) if isinstance(name, str) else None
    if not isinstance(rhs, CVariable):
        _record_stack_alias_refusal_8616(codegen, "carrier_no_recurrence_proof")
        return None
    rhs_variable = _dynamic_tail_validation_getattr_8616(rhs, "variable", None)
    rhs_offset = _dynamic_tail_validation_getattr_8616(rhs_variable, "offset", None)
    rhs_size = _dynamic_tail_validation_getattr_8616(rhs_variable, "size", None)
    carrier_size = _dynamic_tail_validation_getattr_8616(variable, "size", None)
    if not isinstance(rhs_variable, SimStackVariable) or not isinstance(rhs_offset, int):
        _record_stack_alias_refusal_8616(codegen, "carrier_no_stable_slot")
        return None
    if not isinstance(rhs_size, int):
        _record_stack_alias_refusal_8616(codegen, "carrier_no_materialized_local")
        return None
    if isinstance(carrier_size, int) and rhs_size <= carrier_size:
        _record_stack_alias_refusal_8616(codegen, "carrier_width_not_widened")
        return None
    return _stack_slot_fingerprint_from_slot_8616(rhs_offset, rhs_size)


@cython.ccall
def _stack_name_is_generic_for_validation_8616(name: object) -> cython.bint:
    return (
        isinstance(name, str)
        and re.fullmatch(
            r"(?:arg_\d+|local_\d+|s_[0-9a-fA-F]+|v\d+|vvar_\d+|ir_\d+)",
            name,
        )
        is not None
    )


def _resolve_validation_copy_alias_expr_8616(
    node: Any,
    project: Any = None,
    *,
    seen_var_ids: object = None,
) -> Any:
    """Resolve a proven value alias without rewriting segment-register identity."""

    def _impl() -> Any:
        assignment_maps: object
        context: object
        nonlocal node, seen_var_ids
        node = _strip_validation_casts(node)
        context = _validation_alias_node_context_8616(node, project)
        if context is None:
            return None
        variable, codegen, name = context
        variable_id = id(variable)
        if seen_var_ids is None:
            seen_var_ids = set()
        if variable_id in seen_var_ids:
            return None
        seen_var_ids.add(variable_id)
        assignment_maps = _validation_assignment_maps_8616(codegen)
        if assignment_maps is None:
            return None
        var_id_map, name_map, reg_map, first_name_map, _first_reg_map = assignment_maps

        rhs = _validation_alias_rhs_lookup_8616(
            variable=variable,
            variable_id=variable_id,
            name=name,
            var_id_map=var_id_map,
            name_map=name_map,
            reg_map=reg_map,
        )
        resolved_rhs = _acceptable_validation_expr_rhs_8616(rhs)
        if _fresh_alias_rhs_8616(resolved_rhs, node, variable):
            return resolved_rhs
        # Address/traversal order is not a reaching-definition proof. An
        # ambiguous register must never borrow its first physical/name writer.
        if isinstance(variable, SimRegisterVariable):
            return None
        if isinstance(name, str):
            # Validation-only fallback: generic stack carriers often receive a
            # final trivial/non-stack update after their initial widened stack-slot
            # seed is established. Preserve the earliest explicit stack proof for
            # fingerprint canonicalization when the direct map is non-stack noise.
            first_rhs = _acceptable_validation_expr_rhs_8616(first_name_map.get(name))
            if _fresh_alias_rhs_8616(first_rhs, node, variable):
                return first_rhs
        return None

    return _impl()


@cython.ccall
def _validation_alias_node_context_8616(node: Any, project: Any) -> object:
    """Resolve variable/codegen/name gates for copy-alias resolution."""
    codegen: object
    variable: object
    if not isinstance(node, CVariable):
        return None
    variable = _dynamic_tail_validation_getattr_8616(node, "variable", None)
    if variable is None or isinstance(variable, SimTemporaryVariable):
        # Temporary values require the dedicated current-definition proof.
        return None
    codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
    if codegen is None:
        return None
    name = _dynamic_tail_validation_getattr_8616(node, "name", None) or _dynamic_tail_validation_getattr_8616(variable, "name", None)
    if isinstance(variable, SimRegisterVariable):
        reg = _dynamic_tail_validation_getattr_8616(variable, "reg", None)
        register_project = project or _dynamic_tail_validation_getattr_8616(codegen, "project", None)
        register_name = (
            _register_name(register_project, reg, _dynamic_tail_validation_getattr_8616(variable, "size", None))
            if isinstance(reg, int)
            else name
        )
        if isinstance(register_name, str) and register_name.lower() in {"cs", "ds", "es", "ss"}:
            return None
    if not _stack_name_is_generic_for_validation_8616(name) and not isinstance(variable, SimRegisterVariable):
        return None
    return variable, codegen, name


@cython.ccall
def _fresh_alias_rhs_8616(rhs: object, node: Any, variable: Any) -> cython.bint:
    """Check a candidate rhs is usable and does not self-reference the variable."""
    return (
        rhs is not None
        and rhs is not node
        and not _rhs_references_same_variable_8616(rhs, variable)
    )


@cython.ccall
def _validation_assignment_maps_8616(
    codegen: object,
) -> object:
    try:
        from inertia.lowering.real_mode_linear import _ensure_assignment_maps_8616
    except Exception as ex:
        log.debug("assignment map import failed: %s", ex)
        return None
    try:
        var_id_map, name_map, reg_map, _multi_var, _multi_name, _multi_reg, first_name_map, first_reg_map = (
            _ensure_assignment_maps_8616(codegen)
        )
    except Exception:
        return None
    return var_id_map, name_map, reg_map, first_name_map, first_reg_map


@cython.ccall
def _validation_alias_rhs_lookup_8616(*, variable: Any, variable_id: cython.longlong, name: Any, var_id_map: Any, name_map: Any, reg_map: Any) -> Any:
    rhs: object
    rhs = var_id_map.get(variable_id)
    if rhs is None and isinstance(name, str):
        rhs = name_map.get(name)
    if rhs is None and isinstance(variable, SimRegisterVariable):
        reg = _dynamic_tail_validation_getattr_8616(variable, "reg", None)
        size = _dynamic_tail_validation_getattr_8616(variable, "size", None)
        if isinstance(reg, int) and isinstance(size, int):
            rhs = reg_map.get((reg, size))
    return rhs


@cython.ccall
def _acceptable_stack_alias_rhs_8616(value: object) -> object | None:
    value = _strip_validation_casts(value)
    if isinstance(value, (CVariable, CIndexedVariable)):
        return cast(object | None, value)
    if isinstance(value, CUnaryOp) and value.op in {"Dereference", "Reference"}:
        return cast(object | None, value)
    return None


@cython.ccall
def _dirty_virtual_name_8616(node: Any) -> object:
    dirty = _dynamic_tail_validation_getattr_8616(node, "dirty", None)
    varid = _dynamic_tail_validation_getattr_8616(dirty, "varid", None)
    if isinstance(varid, int):
        return f"vvar_{varid}"
    tmp_idx = _dynamic_tail_validation_getattr_8616(dirty, "tmp_idx", None)
    if isinstance(tmp_idx, int):
        return f"tmp_{tmp_idx}"
    return None


@cython.ccall
def _acceptable_validation_expr_rhs_8616(value: object) -> object | None:
    """Keep representable value expressions when following a proven copy."""
    cond: object
    iffalse: object
    iftrue: object
    lhs: object
    operand: object
    rhs: object
    value = _strip_validation_casts(value)
    if isinstance(value, CVariableField):
        # The lowerer checks both layouts after binding to the target.
        from inertia.lowering.gp_stack_local_reload import packed_stack_word_field_8616

        if packed_stack_word_field_8616(value) is None:
            return None
        return value if stack_word_byte_locations_8616(value) else None
    if isinstance(value, (CConstant, CVariable, CIndexedVariable, CDirtyExpression)):
        return cast(object | None, value)
    if isinstance(value, CUnaryOp):
        if value.op in {"Dereference", "Reference"}:
            return cast(object | None, value)
        operand = _acceptable_validation_expr_rhs_8616(value.operand)
        return value if operand is not None else None
    if isinstance(value, CBinaryOp):
        lhs = _acceptable_validation_expr_rhs_8616(value.lhs)
        rhs = _acceptable_validation_expr_rhs_8616(value.rhs)
        return value if lhs is not None and rhs is not None else None
    if isinstance(value, CITE):
        cond = _acceptable_validation_expr_rhs_8616(value.cond)
        iftrue = _acceptable_validation_expr_rhs_8616(value.iftrue)
        iffalse = _acceptable_validation_expr_rhs_8616(value.iffalse)
        return value if cond is not None and iftrue is not None and iffalse is not None else None
    return None


@cython.ccall
def _resolve_validation_dirty_alias_expr_8616(node: Any) -> Any:
    assignment_maps: object
    codegen: object
    first_rhs: object
    resolved: object
    rhs: object
    codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
    if codegen is None:
        return None
    name = _dirty_virtual_name_8616(node)
    if not isinstance(name, str):
        return None
    assignment_maps = _validation_assignment_maps_8616(codegen)
    if assignment_maps is None:
        return None
    _var_id_map, name_map, _reg_map, first_name_map, _first_reg_map = assignment_maps
    rhs = name_map.get(name)
    resolved = _acceptable_validation_expr_rhs_8616(rhs)
    if os.environ.get("INERTIA_DEBUG_TAIL_DIRTY_ALIAS"):
        log.warning(
            "[tail-dirty-alias] name=%r rhs=%r resolved=%r first_rhs=%r",
            name,
            rhs,
            resolved,
            first_name_map.get(name),
        )
    if resolved is not None and resolved is not node:
        return resolved
    first_rhs = first_name_map.get(name)
    resolved = _acceptable_validation_expr_rhs_8616(first_rhs)
    if resolved is not None and resolved is not node:
        return resolved
    return None


@cython.ccall
def _rhs_references_same_variable_8616(value: Any, variable: Any) -> cython.bint:
    current: object
    attr: object
    pending = [_strip_validation_casts(value)]
    seen_nodes: set[cython.longlong] = set()
    while pending:
        current = _strip_validation_casts(pending.pop())
        if current is None:
            continue
        current_id = id(current)
        if current_id in seen_nodes:
            continue
        seen_nodes.add(current_id)
        if isinstance(current, CVariable) and _dynamic_tail_validation_getattr_8616(current, "variable", None) is variable:
            return True
        for attr in ("variable", "index", "operand", "lhs", "rhs", "expr"):
            if hasattr(current, attr):
                pending.append(_dynamic_tail_validation_getattr_8616(current, attr, None))
    return False


def _debug_tail_stack_alias_8616(
    codegen: Any,
    *,
    node: Any = None,
    candidate: object = None,
    alias_keys: object = (),
    binding: object = None,
    final: object = None,
) -> None:
    def _impl() -> None:
        cfunc: object
        target_text: object
        if not os.environ.get("INERTIA_DEBUG_TAIL_STACK_ALIAS"):
            return
        cfunc = _dynamic_tail_validation_getattr_8616(codegen, "cfunc", None) if codegen is not None else None
        func_addr = _dynamic_tail_validation_getattr_8616(cfunc, "addr", None) if cfunc is not None else None
        delta = (
            _dynamic_tail_validation_getattr_8616(_dynamic_tail_validation_getattr_8616(codegen, "project", None), "_inertia_original_linear_delta", None)
            if codegen is not None
            else None
        )
        original = func_addr + delta if isinstance(func_addr, int) and isinstance(delta, int) else func_addr
        target_text = os.environ.get("INERTIA_DEBUG_TAIL_STACK_ALIAS_ADDR")
        target_addr = int(target_text, 0) if isinstance(target_text, str) and target_text.strip() else None
        if isinstance(target_addr, int) and original != target_addr:
            return
        try:
            c_repr = node.c_repr(indent=0) if node is not None else None
        except Exception:
            c_repr = str(node) if node is not None else None
        sys.stderr.write(
            "[TAIL_STACK_ALIAS] "
            f"func={original:#x} raw={c_repr!r} candidate={candidate!r} "
            f"alias_keys={alias_keys!r} binding={binding!r} final={final!r}\n"
        )
        sys.stderr.flush()

    return _impl()


def _debug_tail_stack_alias_indexed_8616(
    codegen: Any,
    *,
    node: Any = None,
    base_var: Any = None,
    index_value: Any = None,
    bridge_key: Any = None,
    bridge_value: Any = None,
    alias_base_offset: Any = None,
    fallback_offset: Any = None,
    selected: Any = None,
    note: object,
) -> None:
    def _impl() -> None:
        cfunc: object
        target_text: object
        if not os.environ.get("INERTIA_DEBUG_TAIL_STACK_ALIAS"):
            return
        cfunc = _dynamic_tail_validation_getattr_8616(codegen, "cfunc", None) if codegen is not None else None
        func_addr = _dynamic_tail_validation_getattr_8616(cfunc, "addr", None) if cfunc is not None else None
        delta = (
            _dynamic_tail_validation_getattr_8616(_dynamic_tail_validation_getattr_8616(codegen, "project", None), "_inertia_original_linear_delta", None)
            if codegen is not None
            else None
        )
        original = func_addr + delta if isinstance(func_addr, int) and isinstance(delta, int) else func_addr
        target_text = os.environ.get("INERTIA_DEBUG_TAIL_STACK_ALIAS_ADDR")
        target_addr = int(target_text, 0) if isinstance(target_text, str) and target_text.strip() else None
        if isinstance(target_addr, int) and original != target_addr:
            return
        try:
            c_repr = node.c_repr(indent=0) if node is not None else None
        except Exception:
            c_repr = str(node) if node is not None else None
        base_offset = _dynamic_tail_validation_getattr_8616(base_var, "offset", None)
        base_size = _dynamic_tail_validation_getattr_8616(base_var, "size", None)
        base_name = _dynamic_tail_validation_getattr_8616(base_var, "name", None)
        sys.stderr.write(
            "[TAIL_STACK_ALIAS_INDEXED] "
            f"func={original:#x} note={note} raw={c_repr!r} "
            f"base_name={base_name!r} base_offset={base_offset!r} base_size={base_size!r} "
            f"index={index_value!r} bridge_key={bridge_key!r} bridge_value={bridge_value!r} "
            f"alias_base_offset={alias_base_offset!r} fallback_offset={fallback_offset!r} "
            f"selected={selected!r}\n"
        )
        sys.stderr.flush()

    return _impl()


@cython.ccall
def _refresh_stack_alias_diagnostics_8616(
    codegen: object, result: StackPointerAliasResult8616
) -> None:
    """Publish validation diagnostics from the consumed alias result.

    The owner performs one ordered propagation pass, so ``iterations`` is
    honestly 1 for any result it produced; refusal flags mirror the current
    result rather than latching a stale True from an earlier failure.
    """
    dynamic = typing.cast(typing.Any, codegen)
    dynamic._inertia_tail_validation_stack_alias_iterations = 1
    dynamic._inertia_tail_validation_stack_alias_nodes = result.visited_nodes
    dynamic._inertia_tail_validation_stack_pointer_aliases = (
        result.aliases if result.complete else {}
    )
    dynamic._inertia_tail_validation_stack_alias_incomplete = not result.complete
    dynamic._inertia_tail_validation_stack_alias_candidate_budget_exceeded = (
        not result.complete
    )


def _stack_alias_map_8616(codegen: object) -> Mapping[cython.longlong, tuple[object, cython.longlong]]:
    def _impl() -> Mapping[cython.longlong, tuple[object, cython.longlong]]:
        cached: object
        root: object
        cached = read_stack_pointer_alias_map_8616(codegen)
        if cached is not None:
            _refresh_stack_alias_diagnostics_8616(codegen, cached)
            if cached.complete:
                return cached.aliases
            return {}
        cfunc = _dynamic_tail_validation_getattr_8616(codegen, "cfunc", None)
        root = _dynamic_tail_validation_getattr_8616(cfunc, "statements", None)
        if root is None:
            dynamic = typing.cast(typing.Any, codegen)
            dynamic._inertia_tail_validation_stack_alias_iterations = 0
            dynamic._inertia_tail_validation_stack_alias_nodes = 0
            dynamic._inertia_tail_validation_stack_pointer_aliases = {}
            return {}

        result = compute_stack_pointer_aliases_8616(codegen, root)
        write_stack_pointer_alias_map_8616(codegen, result)
        _refresh_stack_alias_diagnostics_8616(codegen, result)
        return result.aliases if result.complete else {}

    return _impl()




def _materialized_local_map_8616(codegen: object) -> object:
    def _impl() -> object:
        binding: object
        materialized: dict[cython.longlong, tuple[int | None, str | None]] = {}

        _collect_materialized_variables_in_use_8616(codegen, materialized)
        bindings = _dynamic_tail_validation_getattr_8616(codegen, "_inertia_stack_variable_bindings", None)
        if isinstance(bindings, tuple | list):
            for binding in bindings:
                if not isinstance(binding, StackVariableBinding):
                    continue
                _record_materialized_local_8616(
                    materialized,
                    binding.bp_offset,
                    binding.size if isinstance(binding.size, int) else None,
                    binding.var_name if isinstance(binding.var_name, str) else None,
                )
        return materialized

    return _impl()


@cython.ccall
def _record_materialized_local_8616(
    materialized: object,
    offset: cython.longlong,
    size: int | None,
    name: object,
) -> None:
    """Record the widest materialized size seen for one bp offset."""
    current: object
    current = materialized.get(offset)
    if current is None:
        materialized[offset] = (size, name)
        return
    current_size, current_name = current
    if isinstance(size, int) and (not isinstance(current_size, int) or size > current_size):
        materialized[offset] = (size, name if name is not None else current_name)


@cython.ccall
def _collect_materialized_variables_in_use_8616(
    codegen: object,
    materialized: object,
) -> None:
    """Collect bp stack slots from cfunc variables_in_use into the local map."""
    cvar: object
    variable: object
    cfunc = _dynamic_tail_validation_getattr_8616(codegen, "cfunc", None)
    variables_in_use = _dynamic_tail_validation_getattr_8616(cfunc, "variables_in_use", None)
    if not isinstance(variables_in_use, dict):
        return
    for variable, cvar in variables_in_use.items():
        if not isinstance(variable, SimStackVariable) or _dynamic_tail_validation_getattr_8616(variable, "base", None) != "bp":
            continue
        offset = _dynamic_tail_validation_getattr_8616(variable, "offset", None)
        if not isinstance(offset, int):
            continue
        size = _dynamic_tail_validation_getattr_8616(variable, "size", None)
        name = _dynamic_tail_validation_getattr_8616(variable, "name", None) or _dynamic_tail_validation_getattr_8616(cvar, "name", None)
        _record_materialized_local_8616(
            materialized,
            offset,
            size if isinstance(size, int) else None,
            name if isinstance(name, str) else None,
        )


@cython.ccall
def _stack_canonicalization_bridges_8616(codegen: Any) -> object:
    bridges = _dynamic_tail_validation_getattr_8616(codegen, "_inertia_stack_canonicalization_bridges", None)
    return bridges if isinstance(bridges, dict) else {}


@cython.ccall
def canonicalize_stack_alias_fingerprint_8616(
    value: object,
    *,
    stack_alias_map: Mapping[cython.longlong, tuple[object, cython.longlong]],
    materialized_local_map: Mapping[cython.longlong, tuple[int | None, str | None]],
) -> object:
    """Canonicalize a materialized local stack alias into a stable fingerprint."""
    entry: object
    if not isinstance(value, int):
        return None
    entry = materialized_local_map.get(value)
    if entry is None:
        return None
    size, _name = entry
    return _stack_slot_fingerprint_from_slot_8616(value, size)


@cython.ccall
def _source_arg_stack_slot_fingerprint_8616(offset: cython.longlong, codegen: object, *, size: int | None = None) -> object:
    active_codegen: object
    cfunc: object
    project: object
    source_match: object
    source_size: object
    if not isinstance(offset, int) or offset <= 0 or codegen is None:
        return None
    cfunc = _dynamic_tail_validation_getattr_8616(codegen, "cfunc", None)
    project = _dynamic_tail_validation_getattr_8616(codegen, "project", None)
    active_codegen = _dynamic_tail_validation_getattr_8616(project, "_inertia_tail_validation_active_codegen", None)
    func_addr = _dynamic_tail_validation_getattr_8616(cfunc, "addr", None)
    if (cfunc is None or not isinstance(func_addr, int)) and active_codegen is not None:
        codegen = active_codegen
        cfunc = _dynamic_tail_validation_getattr_8616(codegen, "cfunc", None)
        project = _dynamic_tail_validation_getattr_8616(codegen, "project", project)
    func_addr = _dynamic_tail_validation_getattr_8616(cfunc, "addr", None)
    if not isinstance(func_addr, int) or project is None:
        _debug_source_arg_stack_slot_8616(
            codegen,
            offset=offset,
            size=size,
            reason="missing_function_context",
            final=None,
        )
        return None
    function = _lookup_function_for_call_context_8616(project, func_addr)
    cfunc_abi_offset = c_function_argument_machine_bp_offset_8616(
        cfunc,
        offset,
        size,
    )
    if isinstance(cfunc_abi_offset, int):
        offset = cfunc_abi_offset
    source_match = _source_arg_match_by_offset_8616(function, project, offset, size=size)
    if source_match is not None:
        source_name, source_offset, source_size = source_match
    elif isinstance(cfunc_abi_offset, int):
        source_name = f"arg_{offset:x}"
        source_offset = offset
        source_size = size
    else:
        source_name = _cfunc_source_arg_names_by_offset_8616(cfunc, codegen).get(offset) or ""
        source_offset = offset
        source_size = _cfunc_source_arg_sizes_by_offset_8616(cfunc, codegen).get(offset, size)
    if not isinstance(source_name, str) or not source_name:
        _debug_source_arg_stack_slot_8616(
            codegen,
            offset=offset,
            size=size,
            reason="no_source_arg_name",
            final=None,
        )
        return None
    final = _source_arg_fingerprint_from_slot_8616(
        source_name,
        source_offset,
        source_size if isinstance(source_size, int) and source_size > 0 else None,
    )
    _debug_source_arg_stack_slot_8616(
        codegen,
        offset=offset,
        size=size,
        reason="matched",
        final=final,
    )
    return final


@cython.ccall
def _debug_source_arg_stack_slot_8616(
    codegen: object,
    *,
    offset: cython.longlong,
    size: int | None,
    reason: object,
    final: object,
) -> None:
    cfunc: object
    target_text: object
    if not os.environ.get("INERTIA_DEBUG_TAIL_STACK_ALIAS"):
        return
    cfunc = _dynamic_tail_validation_getattr_8616(codegen, "cfunc", None) if codegen is not None else None
    func_addr = _dynamic_tail_validation_getattr_8616(cfunc, "addr", None) if cfunc is not None else None
    delta = (
        _dynamic_tail_validation_getattr_8616(_dynamic_tail_validation_getattr_8616(codegen, "project", None), "_inertia_original_linear_delta", None)
        if codegen is not None
        else None
    )
    original = func_addr + delta if isinstance(func_addr, int) and isinstance(delta, int) else func_addr
    target_text = os.environ.get("INERTIA_DEBUG_TAIL_STACK_ALIAS_ADDR")
    target_addr = int(target_text, 0) if isinstance(target_text, str) and target_text.strip() else None
    if isinstance(target_addr, int) and original != target_addr:
        return
    sys.stderr.write(
        "[TAIL_SOURCE_ARG_SLOT] "
        f"func={original!r} offset={offset:+#x} size={size!r} reason={reason!r} final={final!r}\n"
    )
    sys.stderr.flush()


def _canonical_or_unresolved_stack_fingerprint_8616(offset: cython.longlong, codegen: Any, *, source: object, node: Any = None) -> object:
    """Preserve exact typed storage ranges before considering legacy carriers."""
    def _impl() -> object:
        normalized: object
        source_arg: object
        stack_var_fp: object
        stack_var_fp = _stack_var_source_fingerprint_8616(offset, codegen, source, node)
        if stack_var_fp is not None:
            return stack_var_fp
        if source == "word_pair":
            source_arg = _source_arg_stack_slot_fingerprint_8616(offset, codegen, size=2)
            if source_arg is not None:
                return source_arg
            return _stack_slot_fingerprint_from_slot_8616(offset, 2)
        source_arg = _source_arg_stack_slot_fingerprint_8616(offset, codegen)
        if source_arg is not None:
            return source_arg
        materialized_local_map = _materialized_local_map_8616(codegen) if codegen is not None else {}
        normalized = canonicalize_stack_alias_fingerprint_8616(
            offset,
            stack_alias_map={},
            materialized_local_map=materialized_local_map,
        )
        if normalized is not None:
            _debug_tail_stack_alias_8616(
                codegen,
                node=node,
                candidate=f"stack:{offset:+#x}",
                alias_keys=(),
                binding=f"bp{offset:+#x}",
                final=normalized,
            )
            return normalized
        return _unresolved_stack_fingerprint_8616(
            codegen, offset, source, node, materialized_local_map
        )

    return _impl()


@cython.ccall
def _stack_var_source_fingerprint_8616(
    offset: cython.longlong, codegen: Any, source: object, node: Any
) -> object:
    """Fingerprint a stack_var-source slot by machine bp offset."""
    machine_offset: object
    if source != "stack_var":
        return None
    variable = _dynamic_tail_validation_getattr_8616(node, "variable", None)
    size = _dynamic_tail_validation_getattr_8616(variable, "size", None)
    if not (isinstance(variable, SimStackVariable) and _dynamic_tail_validation_getattr_8616(variable, "base", None) == "bp"):
        return None
    machine_offset = machine_bp_offset_for_stack_variable_8616(codegen, variable)
    if machine_offset is None:
        return f"unresolved_stack_carrier:SS:BP{offset:+#x}:{source}"
    return _stack_slot_fingerprint_from_slot_8616(
        machine_offset,
        size if isinstance(size, int) and size > 0 else None,
    )


def _unresolved_stack_fingerprint_8616(
    codegen: object,
    offset: cython.longlong,
    source: object,
    node: Any,
    materialized_local_map: Mapping[cython.longlong, tuple[int | None, str | None]],
) -> object:
    """Emit the unresolved-carrier fingerprint with alias-context diagnostics."""
    stack_alias_map = _stack_alias_map_8616(codegen) if codegen is not None else {}
    if codegen is None:
        return f"stack:{offset:+#x}"
    has_alias_context = bool(
        stack_alias_map or materialized_local_map or _dynamic_tail_validation_getattr_8616(codegen, "_inertia_stack_variable_bindings", None)
    )
    if has_alias_context:
        unresolved = f"unresolved_stack_carrier:SS:BP{offset:+#x}:{source}"
        _debug_tail_stack_alias_8616(
            codegen,
            node=node,
            candidate=f"stack:{offset:+#x}",
            alias_keys=tuple(sorted(str(key) for key in iter(stack_alias_map))),
            binding=None,
            final=unresolved,
        )
        return unresolved
    return f"stack:{offset:+#x}"


def _resolve_stack_alias_base_offset_8616(base_expr: Any, codegen: Any, *, seen: object = None) -> int | None:
    def _impl() -> int | None:
        alias_entry: object
        nonlocal base_expr, seen
        if seen is None:
            seen = set()
        while isinstance(base_expr, CTypeCast):
            base_expr = base_expr.expr
        if isinstance(base_expr, CUnaryOp) and base_expr.op == "Reference":
            base_expr = base_expr.operand
            while isinstance(base_expr, CTypeCast):
                base_expr = base_expr.expr
        if not isinstance(base_expr, CVariable):
            return None
        variable = _dynamic_tail_validation_getattr_8616(base_expr, "variable", None)
        if not isinstance(variable, SimStackVariable) or _dynamic_tail_validation_getattr_8616(variable, "base", None) != "bp":
            return None
        variable_id = id(variable)
        if variable_id in seen:
            return None
        seen.add(variable_id)
        alias_entry = _stack_alias_map_8616(codegen).get(variable_id)
        if alias_entry is not None:
            return _resolve_alias_entry_base_offset_8616(codegen, alias_entry, seen)
        return _unproven_carrier_offset_8616(variable, variable_id, codegen)

    return _impl()


@cython.ccall
def _unproven_carrier_offset_8616(variable: Any, variable_id: cython.longlong, codegen: Any) -> int | None:
    """Resolve a non-carrier variable to its own slot; refused carriers refuse."""
    entry: object
    entry = read_stack_pointer_alias_map_8616(codegen)
    if entry is not None and variable_id in entry.refused:
        _record_stack_alias_refusal_8616(codegen, "stack_alias_refused_carrier")
        return None
    offset = _dynamic_tail_validation_getattr_8616(variable, "offset", None)
    return offset if isinstance(offset, int) else None


@cython.ccall
def _resolve_alias_entry_base_offset_8616(
    codegen: Any, alias_entry: object, seen: object
) -> int | None:
    """Resolve the base offset through one recorded alias entry."""
    alias_base_expr, alias_offset = alias_entry
    base_offset = _resolve_stack_alias_base_offset_8616(alias_base_expr, codegen, seen=seen)
    if isinstance(base_offset, int) and isinstance(alias_offset, int):
        return base_offset + alias_offset
    _record_stack_alias_refusal_8616(codegen, "stack_alias_ambiguous_offset")
    return None


def _resolve_stack_offset_from_indexed_8616(node: object, project: object | None = None) -> int | None:
    def _impl() -> int | None:
        codegen: object
        nonlocal node
        node = _strip_validation_casts(node)
        if isinstance(node, CUnaryOp) and node.op == "Reference":
            node = _strip_validation_casts(node.operand)
        if not isinstance(node, CIndexedVariable):
            return None
        base = _strip_validation_casts(_dynamic_tail_validation_getattr_8616(node, "variable", None))
        index = _strip_validation_casts(_dynamic_tail_validation_getattr_8616(node, "index", None))
        index_value = _c_constant_int_value(index)
        if not isinstance(index_value, int):
            return None
        codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
        bridged = _indexed_bridge_offset_8616(node, base, index_value, codegen)
        if isinstance(bridged, int):
            return bridged
        if codegen is None:
            return None
        combined = CBinaryOp(
            "Add",
            base,
            CConstant(index_value, _constant_type_8616(index), codegen=codegen),
            codegen=codegen,
        )
        displacement = _stack_bp_displacement_8616(combined, project, codegen)
        if isinstance(displacement, int):
            return displacement
        canonical_offset = _resolve_stack_alias_base_offset_8616(base, codegen) if codegen is not None else None
        if isinstance(canonical_offset, int):
            _debug_tail_stack_alias_indexed_8616(
                codegen,
                node=node,
                base_var=_dynamic_tail_validation_getattr_8616(base, "variable", None) if isinstance(base, CVariable) else None,
                index_value=index_value,
                alias_base_offset=canonical_offset,
                selected=canonical_offset + index_value,
                note="resolve_indexed_alias_base",
            )
            return canonical_offset + index_value
        return _indexed_fallback_offset_8616(node, base, index_value, codegen)

    return _impl()


@cython.ccall
def _indexed_fallback_offset_8616(
    node: Any, base: Any, index_value: cython.longlong, codegen: Any
) -> int | None:
    """Resolve the fallback stack offset for an indexed base variable."""
    if not isinstance(base, CVariable):
        return None
    variable = _dynamic_tail_validation_getattr_8616(base, "variable", None)
    offset = _dynamic_tail_validation_getattr_8616(variable, "offset", None)
    if not isinstance(variable, SimStackVariable) or not isinstance(offset, int):
        return None
    _debug_tail_stack_alias_indexed_8616(
        codegen,
        node=node,
        base_var=variable,
        index_value=index_value,
        fallback_offset=offset,
        selected=offset + index_value,
        note="resolve_indexed_fallback",
    )
    return offset + index_value


@cython.ccall
def _indexed_bridge_offset_8616(
    node: Any, base: Any, index_value: cython.longlong, codegen: object
) -> int | None:
    """Resolve a bridged canonical offset for an indexed stack value."""
    bridged: object
    if not isinstance(base, CVariable):
        return None
    base_var = _dynamic_tail_validation_getattr_8616(base, "variable", None)
    if not isinstance(base_var, SimStackVariable) or codegen is None:
        return None
    bridge_key = ("indexed_value", id(base_var), index_value)
    bridged = _stack_canonicalization_bridges_8616(codegen).get(bridge_key)
    _debug_tail_stack_alias_indexed_8616(
        codegen,
        node=node,
        base_var=base_var,
        index_value=index_value,
        bridge_key=bridge_key,
        bridge_value=bridged,
        note="resolve_indexed_before_alias",
    )
    return bridged if isinstance(bridged, int) else None


@cython.ccall
def _strip_validation_casts(node: object) -> object:
    while isinstance(node, CTypeCast):
        node = node.expr
    return node


@cython.ccall
def _strip_cosmetic_validation_casts_8616(node: object) -> object:
    """Strip ordinary codegen casts while retaining proven semantic casts."""
    while isinstance(node, CTypeCast) and not isinstance(node, CSemanticCast8616):
        node = node.expr
    return node


@cython.ccall
def _semantic_cast_type_fingerprint_8616(type_: object) -> str:
    """Fingerprint the observable width and signedness of one angr C type."""
    size = _dynamic_tail_validation_getattr_8616(type_, "size", None)
    signed = _dynamic_tail_validation_getattr_8616(type_, "signed", None)
    size_token = str(size) if isinstance(size, int) else "unknown"
    signed_token = str(signed).lower() if isinstance(signed, bool) else "unknown"
    return f"{type(type_).__name__}:bits={size_token}:signed={signed_token}"


@cython.ccall
def _strip_validation_casts_and_dirty_aliases_8616(node: object) -> object:
    resolved: object
    node = _strip_validation_casts(node)
    if isinstance(node, CDirtyExpression):
        resolved = _resolve_validation_dirty_alias_expr_8616(node)
        if resolved is not None and resolved is not node:
            return _strip_validation_casts_and_dirty_aliases_8616(resolved)
    return node


@cython.ccall
def _wrap_not_fingerprint(fingerprint: object) -> object:
    if fingerprint.startswith("Not(") and fingerprint.endswith(")"):
        return fingerprint[4:-1]
    return f"Not({fingerprint})"


@cython.ccall
def _invert_cmp_op_8616(op: object) -> object:
    return {
        "CmpGT": "CmpLE",
        "CmpGE": "CmpLT",
        "CmpLT": "CmpGE",
        "CmpLE": "CmpGT",
        "CmpEQ": "CmpNE",
        "CmpNE": "CmpEQ",
    }.get(op)


def _unsigned_byte_source_8616(node: object) -> object | None:
    """Require an explicit unsigned byte truncation, preserving all other views."""
    if not isinstance(node, CSemanticCast8616):
        return None
    target = node.dst_type
    if isinstance(target, SimTypeChar) and target.signed is False and target.size == 8:
        return node.expr
    return None


def _guest_offset_argument_8616(node: object) -> CVariable | None:
    """Identify only the typed, side-effect-free near stack pointer projection."""
    if not isinstance(node, CFunctionCall) or node.callee_target != "PTR_U16":
        return None
    if not node.tags or node.tags.get("inertia_x86_16_runtime_pointer_helper") != "PTR_U16":
        return None
    if not node.args or len(node.args) != 1:
        return None
    arg = node.args[0]
    if not isinstance(arg, CVariable) or not isinstance(arg.type, SimTypeNearPointer16_8616):
        return None
    if not isinstance(arg.variable, SimStackVariable) or arg.variable.size != 2:
        return None
    return arg


def _reassembled_offset_fingerprint_8616(node: object, project: object) -> object | None:
    """Prove lo8(x) | hi8(x) * 256 equals x for a single guest offset."""
    if not isinstance(node, CBinaryOp) or node.op != "Or":
        return None
    low = _unsigned_byte_source_8616(node.lhs)
    arg = _guest_offset_argument_8616(low)
    if arg is None:
        return None
    scaled = node.rhs
    if not isinstance(scaled, CBinaryOp) or scaled.op != "Mul":
        return None
    if not isinstance(scaled.rhs, CConstant) or scaled.rhs.value != 256:
        return None
    shifted = _unsigned_byte_source_8616(scaled.lhs)
    if not isinstance(shifted, CBinaryOp) or shifted.op != "Shr":
        return None
    if not isinstance(shifted.rhs, CConstant) or shifted.rhs.value != 8:
        return None
    if _guest_offset_argument_8616(shifted.lhs) is not arg:
        return None
    return _expr_fingerprint(low, project)


@cython.ccall
def _stack_word_pair_fingerprint(node: Any, project: Any) -> object:
    if not isinstance(node, CBinaryOp) or node.op != "Or":
        return None
    left, right = node.lhs, node.rhs
    low_offset = _stack_byte_offset_from_expr_8616(left, project)
    high_offset = _stack_byte_offset_from_scaled_expr_8616(right, project, scale=256)
    if not isinstance(low_offset, int) or not isinstance(high_offset, int):
        low_offset = _stack_byte_offset_from_expr_8616(right, project)
        high_offset = _stack_byte_offset_from_scaled_expr_8616(left, project, scale=256)
    if not isinstance(low_offset, int) or not isinstance(high_offset, int):
        return None
    if operator.ne(high_offset, low_offset + 1):
        return None
    return _canonical_or_unresolved_stack_fingerprint_8616(
        low_offset,
        _dynamic_tail_validation_getattr_8616(node, "codegen", None),
        source="word_pair",
        node=node,
    )


@cython.ccall
def _global_word_pair_fingerprint_8616(node: object, project: object) -> object:
    if not isinstance(node, CBinaryOp) or node.op != "Or":
        return None
    left, right = node.lhs, node.rhs
    low_offset = _global_byte_offset_from_expr_8616(left, project)
    high_offset = _global_byte_offset_from_scaled_expr_8616(right, project)
    if not isinstance(low_offset, int) or not isinstance(high_offset, int):
        low_offset = _global_byte_offset_from_expr_8616(right, project)
        high_offset = _global_byte_offset_from_scaled_expr_8616(left, project)
    if not isinstance(low_offset, int) or not isinstance(high_offset, int):
        return None
    if operator.ne(high_offset, low_offset + 1):
        return None
    return f"global:{low_offset:#x}"


@cython.ccall
def _global_word_pair_from_proven_byte_8616(node: object, project: object) -> object:
    if not isinstance(node, CBinaryOp) or node.op != "Or":
        return None
    left, right = node.lhs, node.rhs
    low_offset = _proven_global_byte_offset_8616(left, project)
    high_offset = _ds_linear_byte_offset_from_scaled_expr_8616(right, project)
    if not isinstance(low_offset, int) or not isinstance(high_offset, int):
        low_offset = _proven_global_byte_offset_8616(right, project)
        high_offset = _ds_linear_byte_offset_from_scaled_expr_8616(left, project)
    if not isinstance(low_offset, int) or not isinstance(high_offset, int):
        return None
    if operator.ne(high_offset, low_offset + 1):
        return None
    return f"global:{low_offset:#x}"


@cython.ccall
def _proven_global_byte_offset_8616(node: object, project: object) -> int | None:
    """Return only directly proven global-byte storage, never recurse via a fingerprint."""
    offset = _materialized_global_byte_offset_8616(node)
    if isinstance(offset, int):
        return offset
    offset = _global_byte_offset_from_expr_8616(node, project)
    if isinstance(offset, int):
        return offset
    return None


@cython.ccall
def _materialized_global_byte_offset_8616(node: Any) -> int | None:
    node = _strip_validation_casts_and_dirty_aliases_8616(node)
    if not isinstance(node, CVariable):
        return None
    variable = _dynamic_tail_validation_getattr_8616(node, "variable", None)
    if not isinstance(variable, SimMemoryVariable):
        return None
    addr = _dynamic_tail_validation_getattr_8616(variable, "addr", None)
    return addr if isinstance(addr, int) and addr >= 0 else None


@cython.ccall
def _global_byte_offset_from_expr_8616(node: Any, project: Any) -> int | None:
    node = _strip_validation_casts_and_dirty_aliases_8616(node)
    if isinstance(node, CVariable):
        variable = _dynamic_tail_validation_getattr_8616(node, "variable", None)
        if isinstance(variable, SimMemoryVariable):
            addr = _dynamic_tail_validation_getattr_8616(variable, "addr", None)
            if isinstance(addr, int) and addr >= 0:
                return addr
    if isinstance(node, CUnaryOp) and node.op == "Dereference":
        location = _deref_location_fingerprint_8616(node, project)
        if isinstance(location, str) and location.startswith("global:"):
            try:
                return int(location[len("global:") :], 16)
            except ValueError:
                return None
        segmented_offset = _global_offset_from_segmented_deref_operand_8616(node, project)
        if isinstance(segmented_offset, int):
            return segmented_offset
    return None


@cython.ccall
def _ds_linear_byte_offset_from_expr_8616(node: object, project: object) -> int | None:
    matched: object
    node = _strip_validation_casts_and_dirty_aliases_8616(node)
    if not isinstance(node, CUnaryOp) or node.op != "Dereference":
        return None
    matched = _segment_linear_offset_from_deref_operand_8616(node, project)
    if matched is None:
        return None
    segment_name, offset = matched
    return offset if segment_name == "ds" else None


@cython.ccall
def _ds_linear_byte_offset_from_scaled_expr_8616(node: object, project: object) -> int | None:
    node = _strip_validation_casts_and_dirty_aliases_8616(node)
    if not isinstance(node, CBinaryOp):
        return None
    if node.op == "Mul":
        if _c_constant_int_value(node.lhs) == 256:
            return _ds_linear_byte_offset_from_expr_8616(node.rhs, project)
        if _c_constant_int_value(node.rhs) == 256:
            return _ds_linear_byte_offset_from_expr_8616(node.lhs, project)
    if node.op == "Shl" and _c_constant_int_value(node.rhs) == 8:
        return _ds_linear_byte_offset_from_expr_8616(node.lhs, project)
    return None


@cython.ccall
def _global_offset_from_segmented_deref_operand_8616(node: object, project: object) -> int | None:
    matched: object
    if not isinstance(node, CUnaryOp) or node.op != "Dereference":
        return None
    matched = _segment_linear_offset_from_deref_operand_8616(node, project)
    if matched is None:
        return None
    segment_name, offset = matched
    if segment_name == "ss":
        return None
    if not _segment_linear_lowering_allowed(node, segment_name, project):
        return None
    return offset


@cython.ccall
def _segment_linear_offset_from_deref_operand_8616(
    node: CUnaryOp, project: object
) -> object:
    segment_name: object
    term_segment: object
    sign: object
    term: object
    segment_name = None
    offset = 0
    for sign, term in _flatten_additive_terms_8616(node.operand):
        term_segment = _linear_segment_term_name_8616(term, project)
        if term_segment is not None:
            if sign != 1 or segment_name is not None:
                return None
            segment_name = term_segment
            continue
        value = _c_constant_int_value(term)
        if not isinstance(value, int):
            return None
        offset += sign * value
    if segment_name is None:
        return None
    return segment_name, offset


@cython.ccall
def _linear_segment_term_name_8616(node: object, project: object) -> object:
    node = _strip_validation_casts(node)
    if not isinstance(node, CBinaryOp):
        return None
    if node.op == "Shl":
        if _c_constant_int_value(node.rhs) == 4:
            return _segment_register_expr_name_8616(node.lhs, project)
        if _c_constant_int_value(node.lhs) == 4:
            return _segment_register_expr_name_8616(node.rhs, project)
        return None
    if node.op != "Mul":
        return None
    if _c_constant_int_value(node.rhs) == 16:
        return _segment_register_expr_name_8616(node.lhs, project)
    if _c_constant_int_value(node.lhs) == 16:
        return _segment_register_expr_name_8616(node.rhs, project)
    return None


@cython.ccall
def _segment_register_expr_name_8616(node: Any, project: Any) -> object:
    name: object
    node = _strip_validation_casts(node)
    dirty_fingerprint = _dirty_register_fingerprint_8616(node, project) if isinstance(node, CDirtyExpression) else None
    if isinstance(dirty_fingerprint, str) and dirty_fingerprint.startswith("reg:"):
        name = dirty_fingerprint[len("reg:") :].lower()
        return name if name in {"cs", "ds", "es", "ss"} else None
    if not isinstance(node, CVariable):
        return None
    variable = _dynamic_tail_validation_getattr_8616(node, "variable", None)
    if not isinstance(variable, SimRegisterVariable):
        return None
    reg = _dynamic_tail_validation_getattr_8616(variable, "reg", None)
    if not isinstance(reg, int):
        return None
    name = _dynamic_tail_validation_getattr_8616(_dynamic_tail_validation_getattr_8616(project, "arch", None), "register_names", {}).get(reg)
    if not isinstance(name, str):
        return None
    name = name.lower()
    return name if name in {"cs", "ds", "es", "ss"} else None


@cython.ccall
def _global_byte_offset_from_scaled_expr_8616(node: object, project: object) -> int | None:
    while isinstance(node, CTypeCast):
        node = node.expr
    if not isinstance(node, CBinaryOp):
        return None
    if node.op == "Mul":
        if _c_constant_int_value(node.lhs) == 256:
            return _global_byte_offset_from_expr_8616(node.rhs, project)
        if _c_constant_int_value(node.rhs) == 256:
            return _global_byte_offset_from_expr_8616(node.lhs, project)
    if node.op == "Shl" and _c_constant_int_value(node.rhs) == 8:
        return _global_byte_offset_from_expr_8616(node.lhs, project)
    return None


def _stack_byte_offset_from_expr_8616(node: Any, project: Any) -> int | None:
    """Read byte storage in machine-BP coordinates through its proven owner."""
    def _impl() -> int | None:
        nonlocal node
        node = _strip_validation_casts_and_dirty_aliases_8616(node)
        if isinstance(node, CVariable):
            variable = _dynamic_tail_validation_getattr_8616(node, "variable", None)
            if isinstance(variable, SimStackVariable):
                machine_offset = machine_bp_offset_for_stack_variable_8616(node.codegen, variable)
                return machine_offset if isinstance(machine_offset, int) else None
            offset = _dynamic_tail_validation_getattr_8616(variable, "offset", None)
            if isinstance(offset, int):
                return offset
        if isinstance(node, CUnaryOp) and node.op == "Dereference":
            bp_disp = _match_bp_stack_dereference_8616(node, project)
            if isinstance(bp_disp, int):
                return bp_disp
            operand = _strip_validation_casts(node.operand)
            bridged = _indexed_deref_bridge_offset_8616(node, operand)
            if isinstance(bridged, int):
                return bridged
            indexed_offset = _resolve_stack_offset_from_indexed_8616(node.operand, project)
            if isinstance(indexed_offset, int):
                return indexed_offset
            matched_offset = _match_bp_stack_dereference_8616(node, project)
            return matched_offset if isinstance(matched_offset, int) else None
        indexed_offset = _resolve_stack_offset_from_indexed_8616(node, project)
        if isinstance(indexed_offset, int):
            return indexed_offset
        return None

    return _impl()


@cython.ccall
def _indexed_deref_bridge_offset_8616(node: Any, operand: Any) -> int | None:
    """Resolve the canonicalization-bridge offset for an indexed dereference."""
    bridged: object
    codegen: object
    if not isinstance(operand, CIndexedVariable):
        return None
    base = _strip_validation_casts(_dynamic_tail_validation_getattr_8616(operand, "variable", None))
    index = _strip_validation_casts(_dynamic_tail_validation_getattr_8616(operand, "index", None))
    if isinstance(base, CUnaryOp) and base.op == "Reference":
        base = _strip_validation_casts(base.operand)
    base_var = _dynamic_tail_validation_getattr_8616(base, "variable", None) if isinstance(base, CVariable) else None
    index_value = _c_constant_int_value(index)
    codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
    if not (isinstance(base_var, SimStackVariable) and isinstance(index_value, int) and codegen is not None):
        return None
    bridged = _stack_canonicalization_bridges_8616(codegen).get(
        ("indexed_deref", id(base_var), index_value)
    )
    return bridged if isinstance(bridged, int) else None


@cython.ccall
def stack_word_byte_locations_8616(node: object) -> tuple[str, ...]:
    """Locate each byte of a stack word using its owner's machine BP projection."""
    owner = node
    delta = 0
    if isinstance(node, CVariableField) and not node.var_is_ptr:
        owner = node.variable
        delta = node.field.offset
        if type(delta) is not int or delta < 0 or _stack_field_width_bytes_8616(node.field, node.codegen) != 2:
            return ()
    elif not isinstance(node, CVariable) or not isinstance(node.variable_type, SimTypeShort):
        return ()
    if not isinstance(owner, CVariable) or not isinstance(owner.variable, SimStackVariable):
        return ()
    variable = owner.variable
    if variable.base != "bp" or type(variable.size) is not int or delta + 2 > variable.size:
        return ()
    if owner is node and variable.size != 2:
        return ()
    start = machine_bp_offset_for_stack_variable_8616(owner.codegen, variable)
    if start is None or start + delta + 1 >= 0:
        return ()
    return (
        _stack_slot_fingerprint_from_slot_8616(start + delta, 1),
        _stack_slot_fingerprint_from_slot_8616(start + delta + 1, 1),
    )


def _addressed_word_byte_8616(node: CIndexedVariable) -> str | None:
    """Keep the access width when indexing a byte pointer to a word or word field."""
    pointer = node.variable
    if not isinstance(pointer, CTypeCast) or not isinstance(pointer.dst_type, SimTypePointer):
        return None
    pointee = pointer.dst_type.pts_to
    if not isinstance(pointee, SimTypeChar) or pointee.size != 8:
        return None
    address = pointer.expr
    if not isinstance(address, CUnaryOp) or address.op != "Reference":
        return None
    if not isinstance(node.index, CConstant) or pointer.dst_type.offset != 0:
        return None
    index = node.index.value
    if type(index) is not int or index not in (0, 1):
        return None
    lanes = stack_word_byte_locations_8616(address.operand)
    return lanes[index] if lanes else None


def _stack_indexed_location_fingerprint_8616(node: object, project: object | None = None) -> object:
    def _impl() -> object:
        dynamic_near_pointer: object
        nonlocal node
        node = _strip_validation_casts_and_dirty_aliases_8616(node)
        if isinstance(node, CUnaryOp) and node.op == "Reference":
            node = node.operand
            while isinstance(node, CTypeCast):
                node = node.expr
        if not isinstance(node, CIndexedVariable):
            return None
        byte_location = _addressed_word_byte_8616(node)
        if byte_location is not None:
            return byte_location
        base, index = _indexed_base_index_normalized_8616(node)
        index_value = _c_constant_int_value(index)
        codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
        dynamic_near_pointer = _dynamic_near_pointer_indexed_location_fingerprint_8616(
            node,
            base=base,
            index=index,
            index_value=index_value,
            codegen=codegen,
            project=project,
        )
        if dynamic_near_pointer is not None:
            return dynamic_near_pointer
        if not isinstance(index_value, int):
            return None
        return _indexed_location_fingerprint_tail_8616(
            node, base, index, index_value, codegen, project
        )

    return _impl()


@cython.ccall
def _indexed_base_index_normalized_8616(node: CIndexedVariable) -> tuple[Any, Any]:
    """Normalize an indexed node's base and index through cast/reference peels."""
    base = _dynamic_tail_validation_getattr_8616(node, "variable", None)
    index = _dynamic_tail_validation_getattr_8616(node, "index", None)
    while isinstance(base, CTypeCast):
        base = base.expr
    while isinstance(index, CTypeCast):
        index = index.expr
    if isinstance(base, CUnaryOp) and base.op == "Reference":
        base = base.operand
        while isinstance(base, CTypeCast):
            base = base.expr
    return base, index


@cython.ccall
def _indexed_location_fingerprint_tail_8616(
    node: Any,
    base: Any,
    index: Any,
    index_value: cython.longlong,
    codegen: object,
    project: object | None,
) -> object:
    """Resolve bridged, displacement, or alias fingerprints for an indexed location."""
    bridged: object
    bridged = _indexed_location_bridge_8616(node=node, base=base, index_value=index_value, codegen=codegen)
    if bridged is not None:
        return bridged
    if codegen is None:
        return None
    combined = CBinaryOp(
        "Add",
        base,
        CConstant(index_value, _constant_type_8616(index), codegen=codegen),
        codegen=codegen,
    )
    displacement = _stack_bp_displacement_8616(combined, project, codegen)
    if isinstance(displacement, int):
        return _canonical_or_unresolved_stack_fingerprint_8616(
            displacement,
            codegen,
            source="indexed_combined",
            node=node,
        )
    return _indexed_location_alias_or_fallback_8616(
        node=node, base=base, index_value=index_value, codegen=codegen
    )


@cython.ccall
def _dynamic_near_pointer_indexed_location_fingerprint_8616(
    node: CIndexedVariable,
    *,
    base: object,
    index: object,
    index_value: int | None,
    codegen: object,
    project: object | None,
) -> object:
    """Fingerprint a dynamic indexed write through a proven near-pointer argument."""
    element_type: object
    if isinstance(index_value, int) or codegen is None or not isinstance(base, CVariable):
        return None
    if not _is_validation_near_pointer_arg_cvar_8616(base, codegen):
        return None
    active_project = project or _dynamic_tail_validation_getattr_8616(codegen, "project", None)
    element_type = _dynamic_tail_validation_getattr_8616(node, "variable_type", None)
    base_type = _dynamic_tail_validation_getattr_8616(base, "variable_type", None)
    if element_type is None and isinstance(base_type, SimTypePointer):
        element_type = base_type.pts_to
    element_size = _target_abi_type_size_bytes_8616(element_type, active_project, default=0)
    if not 0 < element_size <= 8:
        return None
    scaled_parts, constant_offset = _scaled_additive_expr_parts_8616(
        index,
        element_size,
        active_project,
        set(),
    )
    if not scaled_parts:
        return None
    address_parts = [
        "Mul(reg:ds,const:16)",
        _expr_fingerprint(base, active_project),
        *scaled_parts,
    ]
    if constant_offset:
        address_parts.append(f"const:{constant_offset}")
    return f"deref:Add({','.join(address_parts)})"


@cython.ccall
def _indexed_location_bridge_8616(*, node: object, base: object, index_value: cython.longlong, codegen: object) -> object:
    bridged: object
    pointer_arg_location: object
    if not (isinstance(base, CVariable) and codegen is not None):
        return None
    pointer_arg_location = _near_pointer_arg_location_fingerprint_8616(base, index_value, codegen)
    if pointer_arg_location is not None:
        return pointer_arg_location
    base_var = _dynamic_tail_validation_getattr_8616(base, "variable", None)
    if not isinstance(base_var, SimStackVariable):
        return None
    bridge_key = ("indexed_value", id(base_var), index_value)
    bridged = _stack_canonicalization_bridges_8616(codegen).get(bridge_key)
    _debug_tail_stack_alias_indexed_8616(
        codegen,
        node=node,
        base_var=base_var,
        index_value=index_value,
        bridge_key=bridge_key,
        bridge_value=bridged,
        note="indexed_location_before_alias",
    )
    if not isinstance(bridged, int):
        return None
    return _canonical_or_unresolved_stack_fingerprint_8616(bridged, codegen, source="indexed_bridge", node=node)


@cython.ccall
def _near_pointer_arg_location_fingerprint_8616(base: object, index_value: cython.longlong, codegen: object) -> object:
    if not isinstance(base, CVariable) or index_value != 0:
        return None
    if not _is_validation_near_pointer_arg_cvar_8616(base, codegen):
        return None
    project = _dynamic_tail_validation_getattr_8616(codegen, "project", None)
    return f"deref:Add(Mul(reg:ds,const:16),{_expr_fingerprint(base, project)})"


@cython.ccall
def _is_validation_near_pointer_arg_cvar_8616(cvar: object, codegen: object) -> cython.bint:
    arg: object
    index: object
    if isinstance(_dynamic_tail_validation_getattr_8616(cvar, "variable_type", None), SimTypePointer):
        return True
    cfunc = _dynamic_tail_validation_getattr_8616(codegen, "cfunc", None)
    arg_list = tuple(_dynamic_tail_validation_getattr_8616(cfunc, "arg_list", ()) or ())
    prototype_args = tuple(_dynamic_tail_validation_getattr_8616(_dynamic_tail_validation_getattr_8616(cfunc, "functy", None), "args", ()) or ())
    cvar_offset = _validation_stack_cvar_offset_8616(cvar)
    for index, arg in enumerate(arg_list):
        if not isinstance(arg, CVariable):
            continue
        same_object = arg is cvar
        same_offset = isinstance(cvar_offset, int) and operator.eq(_validation_stack_cvar_offset_8616(arg), cvar_offset)
        if not same_object and not same_offset:
            continue
        proto_type = prototype_args[index] if index < len(prototype_args) else None
        if isinstance(_dynamic_tail_validation_getattr_8616(arg, "variable_type", None), SimTypePointer) or isinstance(proto_type, SimTypePointer):
            return True
    return False


@cython.ccall
def _validation_stack_cvar_offset_8616(cvar: object) -> int | None:
    variable: object
    if not isinstance(cvar, CVariable):
        return None
    for variable in (_dynamic_tail_validation_getattr_8616(cvar, "variable", None), _dynamic_tail_validation_getattr_8616(cvar, "unified_variable", None)):
        offset = _dynamic_tail_validation_getattr_8616(variable, "offset", None)
        if isinstance(variable, SimStackVariable) and isinstance(offset, int):
            return offset
    return None


def _indexed_location_alias_or_fallback_8616(*, node: Any, base: Any, index_value: cython.longlong, codegen: Any) -> object:
    def _impl() -> object:
        direct_slot: object
        normalized: object
        canonical_offset = _resolve_stack_alias_base_offset_8616(base, codegen) if codegen is not None else None
        if isinstance(canonical_offset, int):
            _debug_tail_stack_alias_indexed_8616(
                codegen,
                node=node,
                base_var=_dynamic_tail_validation_getattr_8616(base, "variable", None) if isinstance(base, CVariable) else None,
                index_value=index_value,
                alias_base_offset=canonical_offset,
                selected=canonical_offset + index_value,
                note="indexed_location_alias_base",
            )
            normalized = canonicalize_stack_alias_fingerprint_8616(
                canonical_offset + index_value,
                stack_alias_map=_stack_alias_map_8616(codegen),
                materialized_local_map=_materialized_local_map_8616(codegen),
            )
            if normalized is not None:
                return normalized
            _record_stack_alias_refusal_8616(codegen, "stack_alias_no_materialized_local")
        if not isinstance(base, CVariable):
            _record_stack_alias_refusal_8616(codegen, "stack_alias_missing_binding")
            return None
        variable = _dynamic_tail_validation_getattr_8616(base, "variable", None)
        offset = _dynamic_tail_validation_getattr_8616(variable, "offset", None)
        if not isinstance(variable, SimStackVariable) or not isinstance(offset, int):
            _record_stack_alias_refusal_8616(codegen, "stack_alias_missing_binding")
            return None
        size = _dynamic_tail_validation_getattr_8616(variable, "size", None)
        if isinstance(size, int) and size > 0:
            direct_slot = _stack_slot_fingerprint_from_slot_8616(offset + index_value, size)
            if direct_slot is not None:
                return direct_slot
        if codegen is not None:
            _record_stack_alias_refusal_8616(codegen, "stack_alias_ambiguous_offset")
            _debug_tail_stack_alias_indexed_8616(
                codegen,
                node=node,
                base_var=variable if isinstance(variable, SimStackVariable) else None,
                index_value=index_value,
                fallback_offset=offset,
                selected=offset + index_value,
                note="indexed_location_fallback",
            )
        return _canonical_or_unresolved_stack_fingerprint_8616(
            offset + index_value, codegen, source="indexed_fallback", node=node
        )

    return _impl()


@cython.ccall
def _stack_byte_offset_from_scaled_expr_8616(
    node: object, project: object, *, scale: cython.longlong
) -> int | None:
    node = _strip_validation_casts_and_dirty_aliases_8616(node)
    if not isinstance(node, CBinaryOp):
        return None
    if node.op == "Mul":
        if operator.eq(_c_constant_int_value(node.lhs), scale):
            return _stack_byte_offset_from_expr_8616(node.rhs, project)
        if operator.eq(_c_constant_int_value(node.rhs), scale):
            return _stack_byte_offset_from_expr_8616(node.lhs, project)
    if node.op == "Shl":
        shift_bits = _c_constant_int_value(node.rhs)
        if shift_bits == 8:
            return _stack_byte_offset_from_expr_8616(node.lhs, project)
    return None


@cython.ccall
def _extract_deref_node(node: object) -> CUnaryOp | None:
    while isinstance(node, CTypeCast):
        node = node.expr
    if isinstance(node, CUnaryOp) and node.op == "Dereference":
        return node
    return None


@cython.ccall
def _extract_deref_scaled_node(node: object, *, scale: cython.longlong) -> CUnaryOp | None:
    while isinstance(node, CTypeCast):
        node = node.expr
    if not isinstance(node, CBinaryOp) or node.op != "Mul":
        return None
    if operator.eq(_c_constant_int_value(node.lhs), scale):
        return _extract_deref_node(node.rhs)
    if operator.eq(_c_constant_int_value(node.rhs), scale):
        return _extract_deref_node(node.lhs)
    return None


def _bool_projection_fingerprint(node: Any, project: Any) -> object:
    def _impl() -> object:
        inner: object
        nonlocal node
        while isinstance(node, CTypeCast):
            node = node.expr

        if isinstance(node, CUnaryOp) and node.op == "Not":
            operand = _dynamic_tail_validation_getattr_8616(node, "operand", None)
            inner = _bool_projection_fingerprint(operand, project)
            if inner is not None:
                return _wrap_not_fingerprint(inner)
            if isinstance(operand, CUnaryOp) and operand.op == "Not":
                return _expr_fingerprint(operand.operand, project)
            return None

        if not isinstance(node, CITE):
            return None

        iftrue = _c_constant_int_value(_dynamic_tail_validation_getattr_8616(node, "iftrue", None))
        iffalse = _c_constant_int_value(_dynamic_tail_validation_getattr_8616(node, "iffalse", None))
        if (iftrue, iffalse) == (1, 0):
            inner = _bool_projection_fingerprint(node.cond, project)
            return inner if inner is not None else _expr_fingerprint(node.cond, project)
        if (iftrue, iffalse) == (0, 1):
            inner = _bool_projection_fingerprint(node.cond, project)
            if inner is None:
                inner = _expr_fingerprint(node.cond, project)
            return _wrap_not_fingerprint(inner)
        return None

    return _impl()


@cython.ccall
def _extract_same_zero_compare_expr_8616(node: object) -> object | None:
    if not isinstance(node, CBinaryOp) or node.op != "CmpEQ":
        return None
    if _c_constant_int_value(node.rhs) == 0:
        return cast(object | None, node.lhs)
    if _c_constant_int_value(node.lhs) == 0:
        return cast(object | None, node.rhs)
    return None


def _extract_zero_flag_source_expr_8616(node: Any) -> Any:
    def _impl() -> Any:
        extracted: object
        mul_source: object
        child: object
        if isinstance(node, CBinaryOp):
            mul_source = _zero_flag_source_from_mul_8616(node)
            if mul_source is not None:
                return mul_source
            for child in (node.lhs, node.rhs):
                if _structured_codegen_node_8616(child):
                    extracted = _extract_zero_flag_source_expr_8616(child)
                    if extracted is not None:
                        return extracted
            return None
        return _zero_flag_source_from_child_8616(node)

    return _impl()


@cython.ccall
def _zero_flag_source_from_mul_8616(node: CBinaryOp) -> Any:
    """Extract a zero-flag source from a Mul-by-64 compare chain."""
    lhs_expr: object
    rhs_expr: object
    source_expr: object
    maybe_logic: object
    maybe_scale: object
    if node.op != "Mul":
        return None
    for maybe_logic, maybe_scale in ((node.lhs, node.rhs), (node.rhs, node.lhs)):
        if _c_constant_int_value(maybe_scale) != 64:
            continue
        source_expr = _extract_same_zero_compare_expr_8616(maybe_logic)
        if source_expr is not None:
            return source_expr
        if not isinstance(maybe_logic, CBinaryOp) or maybe_logic.op != "LogicalAnd":
            continue
        lhs_expr = _extract_same_zero_compare_expr_8616(maybe_logic.lhs)
        rhs_expr = _extract_same_zero_compare_expr_8616(maybe_logic.rhs)
        if lhs_expr is not None and rhs_expr is not None and _same_c_expression_8616(lhs_expr, rhs_expr):
            return lhs_expr
    return None


@cython.ccall
def _zero_flag_source_from_child_8616(node: Any) -> Any:
    """Recurse into a unary/cast node's child for a zero-flag source."""
    if isinstance(node, CUnaryOp):
        child = _dynamic_tail_validation_getattr_8616(node, "operand", None)
    elif isinstance(node, CTypeCast):
        child = _dynamic_tail_validation_getattr_8616(node, "expr", None)
    else:
        return None
    if _structured_codegen_node_8616(child):
        return _extract_zero_flag_source_expr_8616(child)
    return None


@cython.ccall
def _normalize_zero_flag_comparison_8616(node: object) -> object:
    source_expr: object
    if not isinstance(node, CBinaryOp) or node.op not in {"CmpEQ", "CmpNE"}:
        return node

    if _c_constant_int_value(node.rhs) == 0:
        source = node.lhs
    elif _c_constant_int_value(node.lhs) == 0:
        source = node.rhs
    else:
        return node

    source_expr = _extract_zero_flag_source_expr_8616(source)
    if source_expr is None:
        return node
    if node.op == "CmpEQ":
        return source_expr
    return _safe_rebuild_unary_8616("Not", source_expr, node)


def _simplify_expr_for_fingerprint_8616(node: Any) -> Any:
    def _impl() -> Any:
        captured: object
        folded: object
        nonlocal node
        node = _strip_cosmetic_validation_casts_8616(node)
        if isinstance(node, CVariable) and isinstance(node.variable, SimTemporaryVariable):
            captured = resolve_gp_capture_constant_8616(node)
            return captured if captured is not None else node
        if isinstance(node, CUnaryOp):
            operand = _simplify_expr_for_fingerprint_8616(_dynamic_tail_validation_getattr_8616(node, "operand", None))
            if operand is not _dynamic_tail_validation_getattr_8616(node, "operand", None):
                return _safe_rebuild_unary_8616(node.op, operand, node)
            return node
        if not isinstance(node, CBinaryOp):
            return node
        lhs = _simplify_expr_for_fingerprint_8616(node.lhs)
        rhs = _simplify_expr_for_fingerprint_8616(node.rhs)
        folded = _fold_const_binary_8616(node, lhs, rhs)
        if folded is not None:
            return folded
        if lhs is not node.lhs or rhs is not node.rhs:
            return _safe_rebuild_binary_8616(node.op, lhs, rhs, node)
        return node

    return _impl()


@cython.ccall
def _fold_const_binary_8616(node: CBinaryOp, lhs: Any, rhs: Any) -> Any:
    """Fold proven typed constants, then existing zero-operand identities."""
    constant: object
    constant = fold_typed_constant_binary_8616(node, lhs, rhs)
    if constant is not None:
        return constant
    lhs_zero = _c_constant_int_value(lhs) == 0
    rhs_zero = _c_constant_int_value(rhs) == 0
    if node.op == "Mul" and (lhs_zero or rhs_zero):
        return lhs if lhs_zero else rhs
    if node.op in {"Or", "Add", "Xor"}:
        if lhs_zero:
            return rhs
        if rhs_zero:
            return lhs
    if node.op in {"Sub"} and rhs_zero:
        return lhs
    return None


@cython.ccall
def _is_register_expr_8616(node: Any, project: Any, reg_name: object) -> cython.bint:
    node = _strip_validation_casts(node)
    if not isinstance(node, CVariable):
        return False
    variable = _dynamic_tail_validation_getattr_8616(node, "variable", None)
    if operator.eq(runtime_segment_name_for_variable_8616(variable), reg_name):
        return True
    if not isinstance(variable, SimRegisterVariable):
        return False
    reg = _dynamic_tail_validation_getattr_8616(variable, "reg", None)
    if not isinstance(reg, int):
        return False
    try:
        expected = project.arch.registers[reg_name][0]
    except (AttributeError, KeyError, TypeError):
        expected = None
    if isinstance(expected, int) and reg == expected:
        return True
    name = _dynamic_tail_validation_getattr_8616(node, "name", None) or _dynamic_tail_validation_getattr_8616(variable, "name", None)
    return isinstance(name, str) and operator.eq(name.lower(), reg_name)


@cython.ccall
def _is_ss_linear_segment_term_8616(node: object, project: object) -> cython.bint:
    node = _strip_validation_casts(node)
    if not isinstance(node, CBinaryOp):
        return False
    if node.op == "Shl":
        return _is_register_expr_8616(node.lhs, project, "ss") and _c_constant_int_value(node.rhs) == 4
    if node.op != "Mul":
        return False
    return (_is_register_expr_8616(node.lhs, project, "ss") and _c_constant_int_value(node.rhs) == 16) or (
        _is_register_expr_8616(node.rhs, project, "ss") and _c_constant_int_value(node.lhs) == 16
    )


@cython.ccall
def _linear_segment_term_fingerprint_8616(node: object, project: object) -> object:
    """Fingerprint a structural real-mode segment-base term before value aliases."""
    segment_expr: object
    segment_name: object

    node = _strip_validation_casts(node)
    if not isinstance(node, CBinaryOp):
        return None
    segment_expr = None
    if node.op == "Shl" and _c_constant_int_value(node.rhs) == 4:
        segment_expr = node.lhs
    elif node.op == "Mul":
        if _c_constant_int_value(node.rhs) == 16:
            segment_expr = node.lhs
        elif _c_constant_int_value(node.lhs) == 16:
            segment_expr = node.rhs
    if segment_expr is None:
        return None
    for segment_name in ("cs", "ds", "es", "ss"):
        if _is_register_expr_8616(segment_expr, project, segment_name):
            return f"Mul(reg:{segment_name},const:16)"
    return None


@cython.ccall
def _contains_bp_stack_location_expr_8616(node: object, *, seen: object = None) -> cython.bint:
    node = _strip_validation_casts(node)
    if node is None:
        return False
    if seen is None:
        seen = set()
    node_id = id(node)
    if node_id in seen:
        return False
    seen.add(node_id)
    if isinstance(node, CVariable):
        variable = _dynamic_tail_validation_getattr_8616(node, "variable", None)
        return isinstance(variable, SimStackVariable) and _dynamic_tail_validation_getattr_8616(variable, "base", "bp") == "bp"
    if isinstance(node, CIndexedVariable):
        return _contains_bp_stack_location_expr_8616(_dynamic_tail_validation_getattr_8616(node, "variable", None), seen=seen)
    if isinstance(node, CUnaryOp):
        return _contains_bp_stack_location_expr_8616(_dynamic_tail_validation_getattr_8616(node, "operand", None), seen=seen)
    if isinstance(node, CBinaryOp):
        return _contains_bp_stack_location_expr_8616(node.lhs, seen=seen) or _contains_bp_stack_location_expr_8616(
            node.rhs, seen=seen
        )
    return False


@cython.ccall
def _additive_term_parts_8616(
    terms: object, project: object
) -> tuple[str, ...]:
    """Build canonical additive address terms, including distributed scaled offsets."""
    segment_term: object
    sign: object
    term: object
    parts: list[str] = []
    const_total = 0
    for sign, term in terms:
        const_value = _c_constant_int_value(term)
        if isinstance(const_value, int):
            const_total += sign * const_value
            continue
        segment_term = _linear_segment_term_fingerprint_8616(term, project)
        if segment_term is not None:
            parts.append(segment_term if sign > 0 else f"Neg({segment_term})")
            continue
        stripped_term = _strip_validation_casts(term)
        if isinstance(stripped_term, CBinaryOp) and stripped_term.op == "Shl":
            shift = _c_constant_int_value(stripped_term.rhs)
            scaled_lhs = _strip_validation_casts(stripped_term.lhs)
            if (
                isinstance(shift, int)
                and 0 <= shift <= 31
                and isinstance(scaled_lhs, CBinaryOp)
                and scaled_lhs.op in {"Add", "Sub"}
            ):
                scaled_parts, scaled_constant = _scaled_additive_expr_parts_8616(
                    scaled_lhs,
                    1 << shift,
                    project,
                    set(),
                    outer_sign=sign,
                )
                parts.extend(scaled_parts)
                const_total += scaled_constant
                continue
        part = _expr_fingerprint(term, project, set())
        if sign < 0:
            part = f"Neg({part})"
        parts.append(part)
    if const_total != 0 or not parts:
        parts.append(f"const:{const_total!r}")
    return tuple(parts)


@cython.ccall
def _scaled_additive_expr_parts_8616(
    expr: object,
    scale: cython.longlong,
    project: object,
    child_seen: object,
    *,
    outer_sign: cython.longlong = 1,
) -> tuple[tuple[str, ...], cython.longlong]:
    """Scale an additive address expression while keeping constants separate."""
    inner_sign: object
    inner_term: object
    stripped_expr = _strip_cosmetic_validation_casts_8616(expr)
    terms = (
        _flatten_additive_terms_8616(stripped_expr)
        if isinstance(stripped_expr, CBinaryOp) and stripped_expr.op in {"Add", "Sub"}
        else ((1, stripped_expr),)
    )
    parts: list[str] = []
    const_total = 0
    for inner_sign, inner_term in terms:
        sign = outer_sign * inner_sign
        inner_constant = _c_constant_int_value(inner_term)
        if isinstance(inner_constant, int):
            const_total += sign * inner_constant * scale
            continue
        term_fp = _expr_fingerprint(inner_term, project, set(child_seen))
        if scale == 1:
            part = term_fp
        elif scale > 0 and scale & (scale - 1) == 0:
            part = f"Shl({term_fp},const:{scale.bit_length() - 1})"
        else:
            part = f"Mul({term_fp},const:{scale})"
        if sign < 0:
            part = f"Neg({part})"
        parts.append(part)
    return tuple(parts), const_total


@cython.ccall
def _additive_terms_fingerprint_8616(
    terms: object, project: object
) -> str:
    """Canonicalize additive segmented-address terms."""
    return f"Add({','.join(_additive_term_parts_8616(terms, project))})"


def _deref_operand_fingerprint_8616(operand: object, project: object) -> object:
    operand = _strip_validation_casts(operand)
    if not isinstance(operand, CBinaryOp) or operand.op not in {"Add", "Sub"}:
        return _expr_fingerprint(operand, project)
    terms = _flatten_additive_terms_8616(operand)
    has_bp_stack_location = any(_contains_bp_stack_location_expr_8616(term) for _sign, term in iter(terms))
    if not has_bp_stack_location:
        return _additive_terms_fingerprint_8616(terms, project)
    filtered_terms = tuple(
        (sign, term) for sign, term in iter(terms) if not (sign > 0 and _is_ss_linear_segment_term_8616(term, project))
    )
    if operator.eq(len(filtered_terms), len(terms)):
        return _additive_terms_fingerprint_8616(terms, project)
    return _additive_terms_fingerprint_8616(filtered_terms, project)


@cython.ccall
def _expr_fingerprint(node: object, project: object, _seen: object = None) -> object:
    """Fingerprint expression semantics while retaining proven storage coordinates."""
    temporary_scope_token: object
    owns_temporary_scope = _seen is None
    temporary_scope_token = (
        _TEMPORARY_FINGERPRINT_NODES_8616.set({})
        if owns_temporary_scope
        else None
    )
    try:
        return _expr_fingerprint_impl_8616(node, project, _seen)
    finally:
        if temporary_scope_token is not None:
            _TEMPORARY_FINGERPRINT_NODES_8616.reset(temporary_scope_token)


@cython.ccall
def _expr_fingerprint_impl_8616(node: object, project: object, seen: object) -> object:
    """Run one fingerprint pass under the caller's temporary-scope ownership."""
    projection: object
    if seen is None:
        seen = set()
    if node is None:
        return "none"
    node_id = id(node)
    if node_id in seen:
        return "expr_cycle"
    seen.add(node_id)

    projection = proven_stack_projection_fingerprint_8616(node)
    if projection is not None:
        return projection

    node = _simplify_expr_for_fingerprint_8616(node)
    cache_ctx = _fingerprint_cache_ctx_8616(node, project)
    cached = cache_ctx.lookup()
    if isinstance(cached, str):
        return cached

    if isinstance(node, CSemanticCast8616):
        result = _semantic_cast_fingerprint_8616(node, project, seen)
        cache_ctx.store(result, node)
        return result
    return _normalized_expr_fingerprint_8616(node, project, seen, cache_ctx)


@cython.ccall
def _semantic_cast_fingerprint_8616(node: CSemanticCast8616, project: object, seen: object) -> str:
    """Fingerprint a semantic cast through its proven source expression."""
    source_type = _semantic_cast_type_fingerprint_8616(node.src_type)
    destination_type = _semantic_cast_type_fingerprint_8616(node.dst_type)
    expression = _expr_fingerprint(node.expr, project, set(seen))
    return f"SemanticCast({source_type}->{destination_type},{expression})"


@cython.ccall
def _normalized_expr_fingerprint_8616(
    node: object, project: object, seen: object, cache_ctx: _FpCacheCtx8616
) -> object:
    """Fingerprint a normalized expression and store it under its final identity."""
    arm: object
    probe: object
    probe = _fingerprint_probe_lanes_8616(node, project)
    if probe is not None:
        cache_ctx.store(probe, node)
        return probe
    node = _normalize_zero_flag_comparison_8616(node)
    arm = _typed_fingerprint_arm_8616(node, project, seen)
    result = arm if arm is not None else type(node).__name__
    cache_ctx.store(result, node)
    return result


@cython.dataclasses.dataclass
class _FpCacheCtx8616:
    """Cache state for one expression-fingerprint computation."""

    node: object
    cacheable: cython.bint
    cache_key: object
    cache: MutableMapping[tuple[object, cython.longlong, str], str]
    cache_nodes: MutableMapping[tuple[object, cython.longlong, str], object]

    @cython.ccall
    def lookup(self) -> object:
        """Return the cached fingerprint when the node identity matches."""
        cached: object
        if self.cacheable and self.cache_nodes.get(self.cache_key) is self.node:
            cached = self.cache.get(self.cache_key)
            return cached if isinstance(cached, str) else None
        return None

    @cython.ccall
    def store(self, result: object, node: object) -> None:
        """Persist a fingerprint result under the cache budget."""
        if self.cacheable and len(self.cache) <= _EXPR_FINGERPRINT_CACHE_LIMIT_8616:
            self.cache[self.cache_key] = result
            self.cache_nodes[self.cache_key] = node


@cython.ccall
def _fingerprint_cache_ctx_8616(node: object, project: object) -> _FpCacheCtx8616:
    """Resolve the cache maps and cacheability for one expression node."""
    temporary_nodes: object
    cache_key = (
        _dynamic_tail_validation_getattr_8616(project, "_inertia_tv_active_function_addr", None),
        id(node),
        type(node).__name__,
    )
    snapshot_cache_active = bool(_dynamic_tail_validation_getattr_8616(project, "_inertia_tail_validation_snapshot_expr_cache_enabled_8616", False))
    temporary_nodes = _TEMPORARY_FINGERPRINT_NODES_8616.get()
    temporary_fingerprint_node = (
        temporary_nodes is not None and temporary_nodes.get(id(node)) is node
    )
    cacheable = (
        not temporary_fingerprint_node
        and (snapshot_cache_active or not _contains_bp_stack_location_expr_8616(node))
    )
    return _FpCacheCtx8616(
        node=node,
        cacheable=cacheable,
        cache_key=cache_key,
        cache=_expr_fingerprint_cache_8616(project) if cacheable else {},
        cache_nodes=_expr_fingerprint_cache_nodes_8616(project) if cacheable else {},
    )


@cython.ccall
def _fingerprint_probe_lanes_8616(node: object, project: object) -> object:
    """Run the non-recursive storage/projection probe lanes in order."""
    result: object
    probe: object
    for probe in (
        _reassembled_offset_fingerprint_8616,
        _stack_word_pair_fingerprint,
        _global_word_pair_fingerprint_8616,
        _global_word_pair_from_proven_byte_8616,
        _bool_projection_fingerprint,
    ):
        result = probe(node, project)
        if result is not None:
            return result
    return None


@cython.ccall
def _indexed_fingerprint_probes_8616(
    node: object, project: object, seen: object
) -> object:
    """Run the indexed global/stack location probe lanes in order."""
    indexed_global_deref: object
    indexed_global_field_deref: object
    indexed_global_location: object
    indexed_global_field_deref = _global_indexed_field_ds_deref_fingerprint_8616(
        node, project, set(seen or ())
    )
    if indexed_global_field_deref is not None:
        return indexed_global_field_deref
    indexed_global_location = _global_indexed_location_fingerprint_8616(node)
    if indexed_global_location is not None:
        return indexed_global_location
    indexed_global_deref = _global_indexed_ds_deref_fingerprint_8616(node, project, set(seen or ()))
    if indexed_global_deref is not None:
        return indexed_global_deref
    return _stack_indexed_location_fingerprint_8616(node, project)


@cython.ccall
def _fingerprint_dirtied_arm_8616(
    node: object, project: object, seen: object
) -> object:
    """Fingerprint a dirty-expression node through register or virtual names."""
    dirty_register: object
    resolved_dirty: object
    if not isinstance(node, CDirtyExpression):
        return None
    dirty_register = _dirty_register_fingerprint_8616(node, project)
    if dirty_register in {"reg:cs", "reg:ds", "reg:es", "reg:ss"}:
        return dirty_register
    resolved_dirty = _resolve_validation_dirty_alias_expr_8616(node)
    if resolved_dirty is not None and resolved_dirty is not node:
        return _expr_fingerprint(resolved_dirty, project, set(seen or ()))
    if dirty_register is not None:
        return dirty_register
    dirty_name = _dirty_virtual_name_8616(node)
    if isinstance(dirty_name, str):
        return f"virtual:{dirty_name}"
    return "virtual:unknown"


@cython.ccall
def _fingerprint_unary_arm_8616(
    node: object, project: object, seen: object
) -> object:
    """Fingerprint a unary-op node through deref, not, and indexed lanes."""
    indexed_stack_location: object
    inverted: object
    if not isinstance(node, CUnaryOp):
        return None
    indexed_stack_location = _stack_indexed_location_fingerprint_8616(node, project)
    if indexed_stack_location is not None:
        return indexed_stack_location
    if node.op == "Dereference":
        return _fingerprint_deref_arm_8616(node, project, seen)
    operand = _dynamic_tail_validation_getattr_8616(node, "operand", None)
    if node.op == "Not" and isinstance(operand, CBinaryOp):
        inverted = _invert_cmp_op_8616(operand.op)
        if inverted is not None:
            lhs = _expr_fingerprint(operand.lhs, project, set(seen or ()))
            rhs = _expr_fingerprint(operand.rhs, project, set(seen or ()))
            return f"{inverted}({lhs},{rhs})"
    return f"{node.op}({_expr_fingerprint(node.operand, project, set(seen or ()))})"


@cython.ccall
def _fingerprint_deref_arm_8616(
    node: CUnaryOp, project: object, seen: object
) -> object:
    """Fingerprint a dereference through reference-collapse and operand lanes."""
    child_seen = set(seen or ())
    referenced = _dynamic_tail_validation_getattr_8616(node, "operand", None)
    if isinstance(referenced, CUnaryOp) and referenced.op == "Reference":
        # C guarantees that dereferencing the address of an
        # lvalue yields that same lvalue. Canonicalize before
        # location handling so lowering preserves the fingerprint.
        return _expr_fingerprint(referenced.operand, project, child_seen)
    deref_location = _location_fingerprint(node, project, child_seen - {id(node)})
    if isinstance(deref_location, str) and deref_location.startswith(
        ("global:", "stack:", "stack_slot:", "unresolved_stack_carrier:")
    ):
        return deref_location
    operand_fp = _deref_operand_fingerprint_8616(node.operand, project)
    if isinstance(operand_fp, str) and operand_fp.startswith("stack_slot:"):
        return operand_fp
    return f"Dereference({operand_fp})"


_REG_VIEW_NAMES_8616 = {
    ("reg:eax", 0xFFFF): "ax",
    ("reg:ebx", 0xFFFF): "bx",
    ("reg:ecx", 0xFFFF): "cx",
    ("reg:edx", 0xFFFF): "dx",
    ("reg:esi", 0xFFFF): "si",
    ("reg:edi", 0xFFFF): "di",
    ("reg:eax", 0xFF): "al",
    ("reg:ebx", 0xFF): "bl",
    ("reg:ecx", 0xFF): "cl",
    ("reg:edx", 0xFF): "dl",
}


@cython.ccall
def _fingerprint_add_sub_arm_8616(
    node: CBinaryOp, project: object, seen: object
) -> str:
    """Fingerprint an Add/Sub node through flattened additive terms."""
    sign: object
    term: object
    parts: list[str] = []
    const_total = 0
    for sign, term in _flatten_additive_terms_8616(
        node,
        preserve_semantic_casts=True,
    ):
        const_value = _c_constant_int_value(term)
        if isinstance(const_value, int):
            const_total += sign * const_value
            continue
        part = _expr_fingerprint(term, project, set(seen or ()))
        if sign < 0:
            part = f"Neg({part})"
        parts.append(part)
    if const_total != 0 or not parts:
        parts.append(f"const:{const_total!r}")
    return f"Add({','.join(parts)})"


@cython.ccall
def _fingerprint_and_arm_8616(
    node: CBinaryOp, project: object, seen: object
) -> str:
    """Put a literal bit mask on the right before resolving register views.

    Bitwise AND commutes, and moving only a literal leaves the evaluation
    order of all reads and calls intact. Keep semantic casts on both operands.
    """
    view_name: object
    # The expression walker tracks ancestor object identities per branch.
    ancestors = cast("set[int] | None", seen)
    value, literal = node.lhs, node.rhs
    mask = _c_constant_int_value(literal)
    if mask is None and _c_constant_int_value(value) is not None:
        value, literal = literal, value
        mask = _c_constant_int_value(literal)
    parent = _expr_fingerprint(value, project, set(ancestors or ()))
    view_name = _REG_VIEW_NAMES_8616.get((parent, mask)) if isinstance(mask, int) else None
    if view_name is not None:
        return f"reg:{view_name}"
    return f"And({parent},{_expr_fingerprint(literal, project, set(ancestors or ()))})"


@cython.ccall
def _fingerprint_binary_arm_8616(
    node: object, project: object, seen: object
) -> object:
    """Fingerprint a binary-op node through additive, shift, and view lanes."""
    if not isinstance(node, CBinaryOp):
        return None
    if node.op in {"Add", "Sub"}:
        return _fingerprint_add_sub_arm_8616(node, project, seen)
    if node.op == "Shl" and _c_constant_int_value(node.rhs) == 4:
        return f"Mul({_expr_fingerprint(node.lhs, project, set(seen or ()))},const:16)"
    if node.op == "And":
        return _fingerprint_and_arm_8616(node, project, seen)
    lhs = _expr_fingerprint(node.lhs, project, set(seen or ()))
    rhs = _expr_fingerprint(node.rhs, project, set(seen or ()))
    return f"{node.op}({lhs},{rhs})"


def _fingerprint_call_arm_8616(
    node: object, project: object, seen: object
) -> object:
    """Fingerprint a call node through helper, intrinsic, and callee lanes."""
    intrinsic: object
    lowered_insert: object
    runtime_helper: object
    if not isinstance(node, CFunctionCall):
        return None
    runtime_helper = _runtime_segment_helper_fingerprint_8616(node, project)
    if runtime_helper is not None:
        return runtime_helper
    intrinsic = _structured_c_intrinsic_kind_8616(node)
    if intrinsic is not None:
        lowered_insert = lower_structured_insert_call_8616(node)
        if lowered_insert is not None:
            return _expr_fingerprint(lowered_insert, project, set(seen or ()))
        args = ",".join(
            _expr_fingerprint(arg, project, set(seen or ())) for arg in iter(_dynamic_tail_validation_getattr_8616(node, "args", ()) or ())
        )
        return f"intrinsic:{intrinsic.value}({args})"
    callee = _call_target_name(node, project)
    args = ",".join(_expr_fingerprint(arg, project, set(seen or ())) for arg in iter(_dynamic_tail_validation_getattr_8616(node, "args", ()) or ()))
    return f"call:{callee}({args})"


@cython.ccall
def _stack_field_location_fingerprint_8616(node: object) -> object:
    """Return the storage identity of one non-pointer field of a BP-relative local.

    A field evaluates exactly the byte range that starts ``field_offset``
    bytes above its variable, so its identity is its object's coordinate
    narrowed to that range: the machine-BP slot when the object has one,
    shifted by the field offset and sized by the field, otherwise the
    unresolved carrier of the shifted entry-SP offset. The object's own wider
    coordinate is not the field's. Fields of arguments keep their existing
    fingerprints.
    """
    base: object
    variable: object
    field_offset: object
    base_offset: object
    machine_offset: object
    width: object
    if not isinstance(node, CVariableField) or node.var_is_ptr:
        return None
    base = _dynamic_tail_validation_getattr_8616(node, "variable", None)
    if not isinstance(base, CVariable):
        return None
    variable = _dynamic_tail_validation_getattr_8616(base, "variable", None)
    field_offset = _dynamic_tail_validation_getattr_8616(node.field, "offset", None)
    base_offset = _dynamic_tail_validation_getattr_8616(variable, "offset", None)
    if not isinstance(variable, SimStackVariable) or variable.base != "bp":
        return None
    if not _exact_local_field_offsets_8616(base_offset, field_offset):
        return None
    codegen = _dynamic_tail_validation_getattr_8616(base, "codegen", None)
    width = _stack_field_width_bytes_8616(node.field, codegen)
    machine_offset = machine_bp_offset_for_stack_variable_8616(codegen, variable)
    if isinstance(machine_offset, int) and width is not None:
        return _stack_slot_fingerprint_from_slot_8616(machine_offset + field_offset, width)
    return _unresolved_stack_fingerprint_8616(
        codegen, base_offset + field_offset, "stack_var", base,
        _materialized_local_map_8616(codegen) if codegen is not None else {},
    )


@cython.ccall
def _stack_field_width_bytes_8616(field: Any, codegen: object) -> object:
    """Return a field type's byte width on the target, binding an unbound type to the target."""
    type_: object
    bits: object
    type_ = _dynamic_tail_validation_getattr_8616(field, "type", None)
    if not isinstance(type_, SimType):
        return None
    try:
        bits = type_.size
    except ValueError:
        try:
            bits = type_.with_arch(codegen.project.arch).size
        except (AttributeError, TypeError, ValueError):
            return None
    if not isinstance(bits, int) or bits <= 0 or bits % 8 != 0:
        return None
    return bits // 8


@cython.ccall
def _exact_local_field_offsets_8616(base_offset: object, field_offset: object) -> cython.bint:
    """Return whether a local's entry-SP offset and a field's byte offset are exact."""
    return (
        isinstance(base_offset, int)
        and not isinstance(base_offset, bool)
        and base_offset < 0
        and isinstance(field_offset, int)
        and not isinstance(field_offset, bool)
        and field_offset >= 0
    )


@cython.ccall
def _typed_fingerprint_arm_8616(
    node: object, project: object, seen: object
) -> object:
    """Dispatch the typed-node fingerprint arms in precedence order."""
    aggregate_storage: object
    binary: object
    indexed: object
    unary: object
    if isinstance(node, CDirtyExpression):
        return _fingerprint_dirtied_arm_8616(node, project, seen)
    if isinstance(node, CConstant):
        return f"const:{node.value!r}"
    if isinstance(node, CVariable):
        return _location_fingerprint(node, project, set(seen or ()) - {id(node)})
    aggregate_storage = aggregate_field_storage_8616(node)
    if aggregate_storage is not None:
        return f"global:{aggregate_storage.offset:#x}"
    stack_field = _stack_field_location_fingerprint_8616(node)
    if isinstance(stack_field, str):
        return stack_field
    indexed = _indexed_fingerprint_probes_8616(node, project, seen)
    if indexed is not None:
        return indexed
    unary = _fingerprint_unary_arm_8616(node, project, seen)
    if unary is not None:
        return unary
    binary = _fingerprint_binary_arm_8616(node, project, seen)
    if binary is not None:
        return binary
    return _fingerprint_call_arm_8616(node, project, seen)


def _call_target_name(node: CFunctionCall, project: object) -> object:
    target_token: object
    def _addr_token(addr: cython.longlong) -> object:
        canonical = normalize_x86_16_call_target_addr_8616(project, addr)
        return f"addr:{canonical:#x}" if isinstance(canonical, int) else f"addr:{addr:#x}"

    callee = _dynamic_tail_validation_getattr_8616(node, "callee_target", None)
    normalized_callee = normalize_callee_name_8616(callee)
    if isinstance(normalized_callee, str):
        target_token = _callee_target_token_8616(project, normalized_callee)
        if target_token is not None:
            return target_token
    callee_func = _dynamic_tail_validation_getattr_8616(node, "callee_func", None)
    callee_addr = _dynamic_tail_validation_getattr_8616(callee_func, "addr", None)
    if isinstance(callee_addr, int):
        return _addr_token(callee_addr)
    if isinstance(normalized_callee, str):
        return normalized_callee
    name = normalize_callee_name_8616(_dynamic_tail_validation_getattr_8616(callee_func, "name", None))
    if isinstance(name, str):
        resolved_addr = _resolve_call_symbol_addr_8616(project, name)
        if isinstance(resolved_addr, int):
            return _addr_token(resolved_addr)
    if isinstance(name, str):
        return name
    return "<indirect>"


@cython.ccall
def _callee_target_token_8616(project: object, normalized_callee: object) -> object:
    """Resolve a normalized callee name to an address token when provable."""
    match: object
    match = _SUB_TARGET_RE.match(normalized_callee)
    if match is not None:
        try:
            return _addr_token_8616(project, int(match.group("addr"), 16))
        except ValueError:
            pass
    resolved_addr = _resolve_call_symbol_addr_8616(project, normalized_callee)
    if isinstance(resolved_addr, int):
        return _addr_token_8616(project, resolved_addr)
    return None


@cython.ccall
def _addr_token_8616(project: object, addr: cython.longlong) -> object:
    """Format a call target address token through canonical normalization."""
    canonical = normalize_x86_16_call_target_addr_8616(project, addr)
    return f"addr:{canonical:#x}" if isinstance(canonical, int) else f"addr:{addr:#x}"


@cython.ccall
def _resolve_call_symbol_addr_8616(project: object, name: object) -> int | None:
    candidate_project: object
    for candidate_project in _call_symbol_lookup_projects_8616(project):
        resolved_addr = _resolve_call_symbol_addr_in_project_8616(candidate_project, name)
        if isinstance(resolved_addr, int):
            return resolved_addr
    return None


def _call_symbol_lookup_projects_8616(project: Any) -> tuple[object, ...]:
    candidate: object
    projects: list[object] = []
    for candidate in (project, _dynamic_tail_validation_getattr_8616(project, "_inertia_original_project", None)):
        if candidate is not None and all(candidate is not existing for existing in iter(projects)):
            projects.append(candidate)
    return tuple(projects)


@cython.ccall
def _resolve_call_symbol_addr_in_project_8616(project: Any, name: object) -> int | None:
    addr: object
    label: object
    function_addr = _function_addr_by_name_8616(project, name)
    if isinstance(function_addr, int):
        return function_addr
    for addr, label in _dynamic_tail_validation_getattr_8616(_dynamic_tail_validation_getattr_8616(project, "kb", None), "labels", {}).items():
        if isinstance(addr, int) and _call_symbol_names_equivalent_8616(label, name):
            return addr
    metadata = _dynamic_tail_validation_getattr_8616(project, "_inertia_lst_metadata", None)
    code_labels = _dynamic_tail_validation_getattr_8616(metadata, "code_labels", None)
    if isinstance(code_labels, dict):
        for addr, label in code_labels.items():
            if isinstance(addr, int) and _call_symbol_names_equivalent_8616(label, name):
                return addr
    return None


@cython.ccall
def _function_addr_by_name_8616(project: Any, name: object) -> int | None:
    lookup_name: object
    functions = _dynamic_tail_validation_getattr_8616(_dynamic_tail_validation_getattr_8616(project, "kb", None), "functions", None)
    lookup = _dynamic_tail_validation_getattr_8616(functions, "function", None)
    if not callable(lookup):
        return None
    for lookup_name in _call_symbol_lookup_names_8616(name):
        try:
            function = lookup(name=lookup_name, create=False)
        except TypeError:
            continue
        addr = _dynamic_tail_validation_getattr_8616(function, "addr", None)
        if isinstance(addr, int):
            return addr
    return None


@cython.ccall
def _call_symbol_lookup_names_8616(name: object) -> tuple[str, ...]:
    decorated: object
    normalized = normalize_callee_name_8616(name)
    if not isinstance(normalized, str):
        return ()
    names = [normalized]
    undecorated = normalized.lstrip("_")
    decorated = f"_{undecorated}" if undecorated else None
    if decorated is not None and decorated not in names:
        names.append(decorated)
    if undecorated and undecorated not in names:
        names.append(undecorated)
    return tuple(names)


@cython.ccall
def _call_symbol_names_equivalent_8616(left: object, right: object) -> cython.bint:
    left_name = normalize_callee_name_8616(left)
    right_name = normalize_callee_name_8616(right)
    if not isinstance(left_name, str) or not isinstance(right_name, str):
        return False
    return left_name == right_name or operator.eq(left_name.lstrip("_"), right_name.lstrip("_"))


@cython.ccall
def _call_symbol_name_8616(node: CFunctionCall) -> object:
    raw: object
    callee_func = _dynamic_tail_validation_getattr_8616(node, "callee_func", None)
    for raw in (
        _dynamic_tail_validation_getattr_8616(callee_func, "name", None),
        _dynamic_tail_validation_getattr_8616(node, "callee_target", None),
    ):
        normalized = normalize_callee_name_8616(raw)
        if isinstance(normalized, str) and normalized:
            return normalized
    return None


@cython.ccall
def _fingerprint_target_addr_from_summary_8616(summary: Any) -> int | None:
    target_addr: object
    if isinstance(summary, dict):
        target_addr = summary.get("target_addr")
    else:
        target_addr = _dynamic_tail_validation_getattr_8616(summary, "target_addr", None)
    return target_addr if isinstance(target_addr, int) else None


@cython.ccall
def _summarize_x86_16_callsite_for_fingerprint_8616(function: Any, callsite_addr: cython.longlong) -> Any:
    tail_validation_module: object
    tail_validation_module = sys.modules.get("inertia.validation.tail_validation")
    summarize = _dynamic_tail_validation_getattr_8616(tail_validation_module, "summarize_x86_16_callsite", None)
    if callable(summarize):
        return summarize(function, callsite_addr)
    return _summarize_x86_16_callsite_fallback(function, callsite_addr)


@cython.ccall
def build_x86_16_contextual_call_fingerprints(
    root: object,
    project: object,
    *,
    summary_inventory: Mapping[int, CallsiteSummary8616] | None = None,
) -> object:
    """Build evidence-matched callsite fingerprints keyed by C call identity.

    Structured-C traversal order is not machine instruction order after
    structuring or node cloning.  Pairing those sequences positionally can
    therefore assign one callee's identity to another call.  Match explicit
    callsite addresses first, then canonical target identities, and use a
    positional remainder only when exactly one pair remains.
    """

    return _contextual_call_fingerprints_run_8616(root, project, summary_inventory)


def _contextual_call_fingerprints_run_8616(
    root: object,
    project: object,
    summary_inventory: Mapping[int, CallsiteSummary8616] | None,
) -> object:
    """Run evidence-matched callsite fingerprinting for one structured root."""
    function: object
    fingerprint: object
    node: object
    node_id: object
    if root is None:
        return {}
    call_nodes = list(_iter_observable_call_nodes_8616(root))
    if not call_nodes:
        return {}
    fingerprints: dict[cython.longlong, str] = {}
    function = _function_for_call_context_8616(root, project)
    if function is not None:
        contextual_calls = _contextual_calls_for_function_8616(
            function, project, summary_inventory
        )
        unmatched_nodes = list(call_nodes)
        unmatched_calls = list(contextual_calls)

        _match_contextual_calls_8616(
            unmatched_nodes, unmatched_calls, fingerprints,
            lambda node: _call_node_addr_8616(node),
            lambda call: call[0],
        )
        _match_contextual_calls_8616(
            unmatched_nodes, unmatched_calls, fingerprints,
            lambda node: _call_node_target_addr_for_context_8616(node, project),
            lambda call: call[1],
        )
        if len(unmatched_nodes) == 1 and len(unmatched_calls) == 1:
            _record_contextual_call_fingerprint_8616(fingerprints, unmatched_nodes[0], unmatched_calls[0])
    if len(fingerprints) < len(call_nodes):
        for node_id, fingerprint in _build_cod_call_name_fingerprints_8616(root, project, call_nodes).items():
            fingerprints.setdefault(node_id, fingerprint)
    if len(fingerprints) < len(call_nodes):
        for node in call_nodes:
            node_addr = _call_node_addr_8616(node)
            if isinstance(node_addr, int):
                fingerprints.setdefault(id(node), f"callsite:{node_addr:#x}")
    return fingerprints


@cython.ccall
def _contextual_calls_for_function_8616(
    function: Any,
    project: object,
    summary_inventory: object,
) -> object:
    """Collect (callsite_addr, canonical_target) pairs for one function."""
    callsite_addr: object
    sites = tuple(_dynamic_tail_validation_getattr_8616(function, "get_call_sites", list)() or ())
    callsite_addrs = tuple(sorted(sites))
    if not callsite_addrs:
        callsite_addrs = _collect_direct_capstone_callsite_addrs_8616(function)
    contextual_calls: list[tuple[cython.longlong, int | None]] = []
    for callsite_addr in callsite_addrs:
        summary = (
            summary_inventory.get(callsite_addr)
            if summary_inventory is not None
            else _summarize_x86_16_callsite_for_fingerprint_8616(function, callsite_addr)
        )
        target_addr = _fingerprint_target_addr_from_summary_8616(summary)
        contextual_calls.append((callsite_addr, _canonical_contextual_call_target_8616(project, target_addr)))
    return contextual_calls


def _match_contextual_calls_8616(
    unmatched_nodes: object,
    unmatched_calls: object,
    fingerprints: object,
    node_key: Callable[[CFunctionCall], int | None],
    call_key: Callable[[tuple[int, int | None]], int | None],
) -> None:
    """Match call nodes to contextual calls by a shared key extraction."""
    match: object
    node: object
    for node in tuple(unmatched_nodes):
        key = node_key(node)
        if not isinstance(key, int):
            continue
        match = next((item for item in iter(unmatched_calls) if operator.eq(call_key(item), key)), None)
        if match is None:
            continue
        _record_contextual_call_fingerprint_8616(fingerprints, node, match)
        unmatched_nodes.remove(node)
        unmatched_calls.remove(match)


@cython.ccall
def _canonical_contextual_call_target_8616(project: object, target_addr: int | None) -> int | None:
    """Canonicalize one summary target for contextual identity matching."""
    if not isinstance(target_addr, int):
        return None
    canonical = normalize_x86_16_call_target_addr_8616(project, target_addr)
    return canonical if isinstance(canonical, int) else target_addr


@cython.ccall
def _call_node_target_addr_for_context_8616(node: CFunctionCall, project: object) -> int | None:
    """Return a call node's canonical address only when target evidence exists."""
    token = _call_target_name(node, project)
    if not token.startswith("addr:"):
        return None
    try:
        return int(token[5:], 0)
    except ValueError:
        return None


@cython.ccall
def _record_contextual_call_fingerprint_8616(
    fingerprints: object,
    node: CFunctionCall,
    contextual_call: object,
) -> None:
    """Record a proven contextual target, or its explicit callsite fallback."""
    callsite_addr, target_addr = contextual_call
    fingerprints[id(node)] = (
        f"addr:{target_addr:#x}" if isinstance(target_addr, int) else f"callsite:{callsite_addr:#x}"
    )


@cython.ccall
def _function_for_call_context_8616(root: Any, project: Any) -> Any:
    cfunc: object
    function: object
    codegen = _dynamic_tail_validation_getattr_8616(root, "codegen", None)
    cfunc = _dynamic_tail_validation_getattr_8616(codegen, "cfunc", None)
    func_addr = _dynamic_tail_validation_getattr_8616(cfunc, "addr", None)
    if isinstance(func_addr, int):
        function = _lookup_function_for_call_context_8616(project, func_addr)
        if function is not None:
            return function
    if cfunc is not None and (
        callable(_dynamic_tail_validation_getattr_8616(cfunc, "get_call_sites", None)) or _dynamic_tail_validation_getattr_8616(cfunc, "block_addrs_set", None)
    ):
        return cfunc
    return None


def _collect_direct_capstone_callsite_addrs_8616(function: Any) -> object:
    def _impl() -> tuple[cython.longlong, ...]:
        factory: object
        project: object
        block_addr: object
        insn: object
        project = _dynamic_tail_validation_getattr_8616(function, "project", None)
        factory = _dynamic_tail_validation_getattr_8616(project, "factory", None)
        if project is None or factory is None:
            return ()
        callsites: list[cython.longlong] = []
        for block_addr in sorted(_dynamic_tail_validation_getattr_8616(function, "block_addrs_set", ()) or ()):
            try:
                block = factory.block(block_addr, opt_level=0)
            except Exception:
                continue
            for insn in _dynamic_tail_validation_getattr_8616(_dynamic_tail_validation_getattr_8616(block, "capstone", None), "insns", ()) or ():
                if str(_dynamic_tail_validation_getattr_8616(insn, "mnemonic", "") or "").strip().lower() != "call":
                    continue
                address = _dynamic_tail_validation_getattr_8616(insn, "address", None)
                if isinstance(address, int):
                    callsites.append(address)
        return tuple(callsites)

    return _impl()


@cython.ccall
def _call_node_addr_8616(node: Any) -> int | None:
    attr: object
    for attr in ("ins_addr", "addr"):
        value = _dynamic_tail_validation_getattr_8616(node, attr, None)
        if isinstance(value, int):
            return value
    return None


@cython.ccall
def _build_cod_call_name_fingerprints_8616(root: object, project: object, call_nodes: object) -> dict[cython.longlong, str]:
    return {}


def _lookup_function_for_call_context_8616(project: Any, func_addr: cython.longlong) -> Any:
    function: object
    candidate_addr: object
    candidate_addrs: object
    candidate_project: object
    project_variants = _call_context_addr_variants_8616(project, func_addr)

    for candidate_project, candidate_addrs in project_variants:
        functions = _dynamic_tail_validation_getattr_8616(_dynamic_tail_validation_getattr_8616(candidate_project, "kb", None), "functions", None)
        lookup = _dynamic_tail_validation_getattr_8616(functions, "function", lambda **_: None)
        for candidate_addr in candidate_addrs:
            function = lookup(addr=candidate_addr, create=False)
            if function is not None:
                return function
    return None


@cython.ccall
def _call_context_addr_variants_8616(
    project: Any, func_addr: cython.longlong
) -> object:
    """Build (project, candidate-addrs) lookup variants across rebase deltas."""
    original_project: object
    addr: object
    addr_candidates = []
    original_delta = _dynamic_tail_validation_getattr_8616(project, "_inertia_original_linear_delta", None)
    if isinstance(original_delta, int):
        addr_candidates.append(func_addr + original_delta)
        rebased = func_addr - original_delta
        if rebased >= 0:
            addr_candidates.append(rebased)
    addr_candidates.append(func_addr)
    deduped_addrs: list[cython.longlong] = []
    for addr in addr_candidates:
        if addr not in deduped_addrs:
            deduped_addrs.append(addr)

    project_variants: list[tuple[object, tuple[cython.longlong, ...]]] = [(project, tuple(deduped_addrs))]
    original_project = _dynamic_tail_validation_getattr_8616(project, "_inertia_original_project", None)
    if original_project is not None:
        original_addrs = [func_addr]
        if isinstance(original_delta, int):
            original_addrs = [func_addr + original_delta]
        deduped_original_addrs: list[cython.longlong] = []
        for addr in original_addrs:
            if addr >= 0 and addr not in deduped_original_addrs:
                deduped_original_addrs.append(addr)
        project_variants.append((original_project, tuple(deduped_original_addrs)))
    return project_variants


@cython.ccall
def _call_walkable_8616(child: object) -> cython.bint:
    """Check whether a child node is present and walkable for call discovery."""
    if child is None:
        return False
    if isinstance(child, CFunctionCall):
        return not _is_runtime_segment_helper_call_8616(child) and not _is_structured_c_intrinsic_call_8616(child)
    return True


def _iter_observable_call_nodes_8616(node: object, _seen: object = None) -> Iterator[CFunctionCall]:
    yield from _iter_call_nodes_impl_8616(node, _seen)


def _iter_call_nodes_impl_8616(node: object, seen: object) -> Iterator[CFunctionCall]:
    """Yield observable calls for one node, guarding against shared subnodes."""
    stmt: object
    if node is None:
        return
    if seen is None:
        seen = set()
    node_id = id(node)
    if node_id in seen:
        return
    seen.add(node_id)
    if isinstance(node, CStatements):
        for stmt in _dynamic_tail_validation_getattr_8616(node, "statements", ()) or ():
            yield from _iter_call_nodes_impl_8616(stmt, seen)
        return
    if isinstance(node, CFunctionCall):
        if not _is_runtime_segment_helper_call_8616(node) and not _is_structured_c_intrinsic_call_8616(node):
            yield node
        return
    if isinstance(node, CAssignment):
        rhs = _dynamic_tail_validation_getattr_8616(node, "rhs", None)
        if _call_walkable_8616(rhs):
            yield from _iter_call_nodes_impl_8616(rhs, seen)
        return
    yield from _iter_generic_child_call_nodes_8616(node, seen)


def _iter_generic_child_call_nodes_8616(node: object, seen: object) -> Iterator[CFunctionCall]:
    """Walk every generic structured-C child slot for observable calls."""
    child: object
    else_node: object
    arg: object
    attr: object
    body: object
    cond: object
    for attr in ("retval", "condition", "cond", "expr", "lhs", "rhs", "operand"):
        child = _dynamic_tail_validation_getattr_8616(node, attr, None)
        if _call_walkable_8616(child):
            yield from _iter_call_nodes_impl_8616(child, seen)
    if hasattr(node, "condition_and_nodes"):
        for cond, body in _dynamic_tail_validation_getattr_8616(node, "condition_and_nodes", ()) or ():
            if _call_walkable_8616(cond):
                yield from _iter_call_nodes_impl_8616(cond, seen)
            yield from _iter_call_nodes_impl_8616(body, seen)
    for arg in tuple(_dynamic_tail_validation_getattr_8616(node, "args", ()) or ()):
        yield from _iter_call_nodes_impl_8616(arg, seen)
    else_node = _dynamic_tail_validation_getattr_8616(node, "else_node", None)
    if else_node is not None:
        yield from _iter_call_nodes_impl_8616(else_node, seen)
    for attr in ("body", "initializer", "iterator"):
        child = _dynamic_tail_validation_getattr_8616(node, attr, None)
        if child is not None:
            yield from _iter_call_nodes_impl_8616(child, seen)


@cython.ccall
def _location_fingerprint(
    node: object,
    project: object,
    _seen: object = None,
    *,
    resolve_copy_alias: cython.bint = True,
) -> object:
    return _location_fingerprint_impl_8616(node, project, _seen, resolve_copy_alias=resolve_copy_alias)


@cython.ccall
def _location_fingerprint_impl_8616(
    node: object,
    project: object,
    seen: object,
    *,
    resolve_copy_alias: cython.bint,
) -> object:
    """Resolve one storage location under cycle-guarded alias tracking."""
    early: object
    indexed_global_location: object
    indexed_stack_location: object
    if seen is None:
        seen = set()
    node_id = id(node)
    if node_id in seen:
        return "alias_cycle"
    seen.add(node_id)
    early = _location_fingerprint_early_arms_8616(node, project, seen, resolve_copy_alias)
    if early is not None:
        return early

    indexed_stack_location = _stack_indexed_location_fingerprint_8616(node)
    if indexed_stack_location is not None:
        return indexed_stack_location

    if isinstance(node, CIndexedVariable):
        indexed_global_location = _global_indexed_location_fingerprint_8616(node)
        if indexed_global_location is not None:
            return indexed_global_location

    if isinstance(node, CUnaryOp) and node.op == "Dereference":
        deref_fingerprint = _deref_location_fingerprint_8616(node, project)
        if isinstance(deref_fingerprint, str):
            return deref_fingerprint

    child_seen = set(seen)
    child_seen.discard(node_id)
    return _expr_fingerprint(node, project, child_seen)


@cython.ccall
def _location_fingerprint_early_arms_8616(
    node: object,
    project: object,
    seen: object,
    resolve_copy_alias: cython.bint,
) -> object:
    """Resolve the typed early location arms before generic expression fallback."""
    dirty_name: object
    dirty_register: object
    runtime_location: object
    if isinstance(node, CFunctionCall):
        runtime_location = _runtime_segment_helper_location_8616(node, project)
        if runtime_location is not None:
            return runtime_location
    if isinstance(node, CDirtyExpression) and not resolve_copy_alias:
        dirty_register = _dirty_register_fingerprint_8616(node, project)
        if dirty_register is not None:
            return dirty_register
        dirty_name = _dirty_virtual_name_8616(node)
        if dirty_name is not None:
            return f"virtual:{dirty_name}"
    if isinstance(node, CVariable):
        variable_fingerprint = _cvariable_location_fingerprint_8616(
            node, project, _seen=seen, resolve_copy_alias=resolve_copy_alias
        )
        if isinstance(variable_fingerprint, str):
            return variable_fingerprint
    if isinstance(node, CTypeCast):
        return _location_fingerprint(node.expr, project, seen, resolve_copy_alias=resolve_copy_alias)
    return None


@cython.ccall
def _cvariable_location_fingerprint_8616(node: Any, project: Any, *, _seen: object, resolve_copy_alias: cython.bint) -> object:
    """Return a terminating storage identity for an angr structured-C variable."""

    return _cvariable_location_fingerprint_impl_8616(
        node, project, seen=_seen, resolve_copy_alias=resolve_copy_alias
    )


@cython.ccall
def _cvariable_location_fingerprint_impl_8616(
    node: Any,
    project: Any,
    *,
    seen: object,
    resolve_copy_alias: cython.bint,
) -> object:
    """Resolve the terminating storage identity for one structured-C variable."""
    resolved_alias: object
    source_arg_fingerprint: object
    widened: object
    variable = _dynamic_tail_validation_getattr_8616(node, "variable", None)
    codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
    name = _dynamic_tail_validation_getattr_8616(node, "name", None) or _dynamic_tail_validation_getattr_8616(variable, "name", None)
    widened = _widened_cvar_fingerprint_8616(node, variable, codegen, name)
    if widened is not None:
        return widened
    if isinstance(variable, SimStackVariable):
        source_arg_fingerprint = _source_arg_location_fingerprint_8616(node, project)
        if source_arg_fingerprint is not None:
            return source_arg_fingerprint
        offset = _dynamic_tail_validation_getattr_8616(variable, "offset", None)
        if isinstance(offset, int):
            return _canonical_or_unresolved_stack_fingerprint_8616(offset, codegen, source="stack_var", node=node)
        return "stack:unknown"
    resolved_alias = (
        _resolve_validation_copy_alias_expr_8616(node, project, seen_var_ids=seen)
        if resolve_copy_alias
        else None
    )
    if resolved_alias is not None and resolved_alias is not node:
        resolved_location = _location_fingerprint(resolved_alias, project, seen - {id(node)})
        if isinstance(resolved_location, str):
            return resolved_location
    return _terminal_cvar_location_fingerprint_8616(variable, name, project)


@cython.ccall
def _widened_cvar_fingerprint_8616(
    node: Any, variable: Any, codegen: object, name: Any
) -> object:
    """Resolve a proven widened-carrier slot fingerprint for a named variable."""
    if codegen is None or not isinstance(name, str):
        return None
    if os.environ.get("INERTIA_DEBUG_TAIL_STACK_ALIAS"):
        log.warning(
            "[tail-carrier] cvar_id=%s name=%r obj=%r var=%r unified=%r keys=%r widened_hit=%r",
            id(node),
            name,
            node,
            variable,
            _dynamic_tail_validation_getattr_8616(node, "unified_variable", None),
            _candidate_widened_keys_8616(node),
            _lookup_widened_carrier_proof_8616(node, codegen),
        )
    return _widened_carrier_slot_fingerprint_8616(name, value=node, variable=variable, codegen=codegen)


@cython.ccall
def _terminal_cvar_location_fingerprint_8616(variable: Any, name: Any, project: Any) -> object:
    """Resolve the terminal storage identity for register, memory, and virtual variables."""
    runtime_gp_name: object
    runtime_segment_name: object
    if isinstance(variable, SimRegisterVariable) and _dynamic_tail_validation_getattr_8616(variable, "reg", None) is not None:
        return f"reg:{_register_name(project, variable.reg, variable.size)}"
    if isinstance(variable, SimMemoryVariable):
        runtime_gp_name = runtime_gp_name_for_variable_8616(variable)
        if runtime_gp_name is not None:
            return f"reg:{runtime_gp_name}"
        runtime_segment_name = runtime_segment_name_for_variable_8616(variable)
        if runtime_segment_name is not None:
            return f"reg:{runtime_segment_name}"
        addr = _dynamic_tail_validation_getattr_8616(variable, "addr", None)
        if isinstance(addr, int) and addr < 0:
            return f"stack:{addr:+#x}"
        return f"global:{addr:#x}" if isinstance(addr, int) else "global:unknown"
    if isinstance(variable, SimTemporaryVariable):
        return f"virtual:tmp_{variable.tmp_id}"
    if isinstance(name, str) and name:
        return f"virtual:{name}"
    return f"virtual:{type(variable).__name__}:unknown"


@cython.ccall
def _global_indexed_location_fingerprint_8616(node: Any) -> object:
    node = _strip_validation_casts(node)
    if not isinstance(node, CIndexedVariable):
        return None
    base = _strip_validation_casts(_dynamic_tail_validation_getattr_8616(node, "variable", None))
    index = _strip_validation_casts(_dynamic_tail_validation_getattr_8616(node, "index", None))
    if isinstance(base, CUnaryOp) and base.op == "Reference":
        base = _strip_validation_casts(base.operand)
    if not isinstance(base, CVariable):
        return None
    variable = _dynamic_tail_validation_getattr_8616(base, "variable", None)
    if not isinstance(variable, SimMemoryVariable):
        return None
    addr = _dynamic_tail_validation_getattr_8616(variable, "addr", None)
    elem_size = _dynamic_tail_validation_getattr_8616(variable, "size", None)
    index_value = _c_constant_int_value(index)
    if not isinstance(addr, int) or not isinstance(elem_size, int) or not isinstance(index_value, int):
        return None
    if addr < 0 or elem_size <= 0:
        return None
    return f"global:{(addr + index_value * elem_size) & 0xFFFF:#x}"


def _indexed_global_write_location_fingerprints_8616(node: object, project: object) -> object:
    """Return byte-precise locations for a proven indexed global lvalue."""
    access_size: object
    codegen: object
    subject: object

    subject = _indexed_global_write_subject_8616(node)
    if subject is None:
        return ()
    node, field_offset, access_size = subject
    base = _strip_validation_casts(_dynamic_tail_validation_getattr_8616(node, "variable", None))
    index = _strip_validation_casts(_dynamic_tail_validation_getattr_8616(node, "index", None))
    if isinstance(base, CUnaryOp) and base.op == "Reference":
        base = _strip_validation_casts(base.operand)
    if not isinstance(base, CVariable):
        return ()
    codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
    if codegen is not None and _is_validation_near_pointer_arg_cvar_8616(base, codegen):
        # The SimMemoryVariable address on an angr pointer argument is its
        # frame/argument carrier, not a fixed global address. Let the generic
        # location fingerprint preserve the symbolic near-pointer dereference.
        return ()
    variable = _dynamic_tail_validation_getattr_8616(base, "variable", None)
    if not isinstance(variable, SimMemoryVariable):
        return ()
    addr = _dynamic_tail_validation_getattr_8616(variable, "addr", None)
    elem_size = _dynamic_tail_validation_getattr_8616(variable, "size", None)
    if not isinstance(addr, int) or not isinstance(elem_size, int) or addr < 0 or not 0 < elem_size <= 8:
        return ()
    write_size = elem_size if access_size is None else access_size
    if not 0 < write_size <= 8:
        return ()
    index_value = _c_constant_int_value(index)
    if isinstance(index_value, int):
        first_byte = (addr + index_value * elem_size + field_offset) & 0xFFFF
        return tuple(f"global:{(first_byte + byte_offset) & 0xFFFF:#x}" for byte_offset in range(write_size))
    return _scaled_indexed_global_locations_8616(index, elem_size, addr, field_offset, write_size, project)


@cython.ccall
def _scaled_indexed_global_locations_8616(
    index: Any,
    elem_size: cython.longlong,
    addr: cython.longlong,
    field_offset: cython.longlong,
    write_size: cython.longlong,
    project: object,
) -> tuple[str, ...]:
    """Return byte-precise locations for a scaled non-constant global index."""
    scaled_parts, index_constant = _scaled_additive_expr_parts_8616(index, elem_size, project, set())
    if not scaled_parts:
        return ()
    locations: list[str] = []
    for byte_offset in range(write_size):
        byte_addr = (addr + index_constant + field_offset + byte_offset) & 0xFFFF
        terms = (f"Reference(global:{byte_addr:#x})", *scaled_parts)
        locations.append(f"deref:Add({','.join(terms)})")
    return tuple(locations)


@cython.ccall
def _indexed_global_write_subject_8616(
    node: object,
) -> object:
    """Unwrap an indexed global lvalue and its proven memory-helper access width."""
    access_size: object
    candidate: object
    displacement: object

    node = _strip_validation_casts(node)
    field_offset = 0
    access_size = None
    if isinstance(node, CFunctionCall):
        helper_widths = {"MEM_U8": 1, "MEM_U16": 2, "MEM_U32": 4}
        access_size = helper_widths.get(node.callee_target)
        args = tuple(node.args or ())
        if access_size is None or len(args) != 1:
            return None
        node = _strip_validation_casts(args[0])
        if isinstance(node, CBinaryOp) and node.op == "Add":
            for candidate, displacement in ((node.lhs, node.rhs), (node.rhs, node.lhs)):
                constant = _c_constant_int_value(_strip_validation_casts(displacement))
                if isinstance(constant, int):
                    node = _strip_validation_casts(candidate)
                    field_offset = constant
                    break
            else:
                return None
        if isinstance(node, CUnaryOp) and node.op in {"Reference", "AddressOf"}:
            node = _strip_validation_casts(node.operand)
    if not isinstance(node, CIndexedVariable) or field_offset < 0:
        return None
    return node, field_offset, access_size


@cython.ccall
def _global_indexed_ds_deref_fingerprint_8616(
    node: Any,
    project: Any,
    child_seen: object,
    *,
    field_offset: cython.longlong = 0,
) -> object:
    """Canonicalize a proven indexed DS global to its segmented byte address."""
    node = _strip_validation_casts(node)
    if not isinstance(node, CIndexedVariable):
        return None
    base = _strip_validation_casts(_dynamic_tail_validation_getattr_8616(node, "variable", None))
    index = _strip_cosmetic_validation_casts_8616(node.index)
    if isinstance(base, CUnaryOp) and base.op == "Reference":
        base = _strip_validation_casts(base.operand)
    if not isinstance(base, CVariable):
        return None
    variable = _dynamic_tail_validation_getattr_8616(base, "variable", None)
    if not isinstance(variable, SimMemoryVariable):
        return None
    addr = _dynamic_tail_validation_getattr_8616(variable, "addr", None)
    elem_size = _dynamic_tail_validation_getattr_8616(variable, "size", None)
    if not isinstance(addr, int) or not isinstance(elem_size, int) or field_offset < 0:
        return None
    if addr < 0 or elem_size <= 0:
        return None
    if isinstance(_c_constant_int_value(index), int):
        return None
    byte_addr = (addr + field_offset) & 0xFFFF
    scaled_parts, index_constant = _scaled_additive_expr_parts_8616(
        index,
        elem_size,
        project,
        child_seen,
    )
    address_parts = (*scaled_parts, f"const:{(byte_addr + index_constant) & 0xFFFF}")
    return f"Dereference(Add(Mul(reg:ds,const:16),{','.join(address_parts)}))"


@cython.ccall
def _global_indexed_field_ds_deref_fingerprint_8616(
    node: object,
    project: object,
    child_seen: object,
) -> object:
    """Canonicalize a non-pointer indexed global field to its segmented byte address."""
    node = _strip_validation_casts(node)
    if not isinstance(node, CVariableField) or node.var_is_ptr:
        return None
    field_offset = node.field.offset
    if not isinstance(field_offset, int):
        return None
    return _global_indexed_ds_deref_fingerprint_8616(
        node.variable,
        project,
        child_seen,
        field_offset=field_offset,
    )


@cython.ccall
def _deref_location_fingerprint_8616(node: Any, project: Any) -> object:
    evidenced_indexed_store: object
    indexed_stack_location: object
    seg_name: object
    stable_ss_location: object
    evidenced_indexed_store = _indexed_store_evidence_location_fingerprint_8616(node)
    if evidenced_indexed_store is not None:
        return evidenced_indexed_store
    stack_disp = _match_bp_stack_dereference_8616(node, project)
    if isinstance(stack_disp, int):
        return _canonical_or_unresolved_stack_fingerprint_8616(
            stack_disp,
            _dynamic_tail_validation_getattr_8616(node, "codegen", None),
            source="bp_deref",
            node=node,
        )
    codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
    stable_ss_location = _stable_ss_deref_fingerprint_8616(node, project, codegen)
    if stable_ss_location is not None:
        return stable_ss_location
    operand = _strip_validation_casts(node.operand)
    bridged = _indexed_deref_bridge_fingerprint_8616(node, operand)
    if isinstance(bridged, str):
        return bridged
    indexed_stack_location = _stack_indexed_location_fingerprint_8616(node.operand, project)
    if indexed_stack_location is not None:
        return indexed_stack_location
    seg_name, linear = _match_segmented_dereference_8616(node, project)
    if seg_name is not None:
        if isinstance(linear, int) and _segment_linear_lowering_allowed(node, seg_name, project):
            return f"global:{linear:#x}"
        return f"deref:{seg_name}:{linear:#x}" if isinstance(linear, int) else f"deref:{seg_name}:unknown"
    return f"deref:{_deref_operand_fingerprint_8616(node.operand, project)}"


@cython.ccall
def _stable_ss_deref_fingerprint_8616(node: Any, project: Any, codegen: object) -> object:
    """Resolve a stable SS-linear stack dereference to its canonical slot."""
    stable_ss_access: object
    if codegen is None:
        return None
    try:
        from inertia.lowering.real_mode_linear import match_stable_ss_linear_stack_access_8616
    except Exception:
        stable_ss_access = None
    else:
        stable_ss_access = match_stable_ss_linear_stack_access_8616(node, project, codegen)
    if stable_ss_access is not None and isinstance(_dynamic_tail_validation_getattr_8616(stable_ss_access, "displacement", None), int):
        return _canonical_or_unresolved_stack_fingerprint_8616(
            stable_ss_access.displacement,
            codegen,
            source="stable_ss_linear",
            node=node,
        )
    return None


@cython.ccall
def _indexed_store_evidence_location_fingerprint_8616(node: object) -> object:
    """Canonicalize a raw indexed store only from unique decoded store evidence."""
    index_shift: object
    index_stack_offset: object
    sign: object
    term: object

    if not isinstance(node, CUnaryOp) or node.op != "Dereference":
        return None
    codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
    evidence = _dynamic_tail_validation_getattr_8616(
        codegen,
        "_inertia_indexed_global_store_evidence_8616",
        (),
    )
    if not isinstance(evidence, tuple) or not evidence:
        return None
    operand = _strip_validation_casts(node.operand)
    if not isinstance(operand, CBinaryOp) or operand.op not in {"Add", "Sub"}:
        return None
    base_offsets: list[cython.longlong] = []
    non_base_term_count = 0
    for sign, term in _flatten_additive_terms_8616(operand):
        stripped_term = _strip_validation_casts(term)
        if isinstance(stripped_term, CUnaryOp) and stripped_term.op == "Reference":
            stripped_term = _strip_validation_casts(stripped_term.operand)
        variable = (
            _dynamic_tail_validation_getattr_8616(stripped_term, "variable", None)
            if isinstance(stripped_term, CVariable)
            else None
        )
        addr = (
            _dynamic_tail_validation_getattr_8616(variable, "addr", None)
            if isinstance(variable, SimMemoryVariable)
            else None
        )
        if sign > 0 and isinstance(addr, int) and addr >= 0:
            base_offsets.append(addr & 0xFFFF)
        else:
            non_base_term_count += 1
    if len(base_offsets) != 1 or non_base_term_count == 0:
        return None
    byte_addr = base_offsets[0]
    candidates = {
        (fact.index_stack_offset, fact.index_shift)
        for fact in iter(evidence)
        if isinstance(fact, IndexedSegmentedGlobalStoreEvidence8616)
        and 0 < fact.width <= 8
        and byte_addr in {((fact.base_offset + byte_offset) & 0xFFFF) for byte_offset in range(fact.width)}
    }
    if len(candidates) != 1:
        return None
    index_stack_offset, index_shift = next(iter(candidates))
    if index_shift < 0 or index_shift > 4:
        return None
    index_fingerprint = _stack_slot_fingerprint_from_slot_8616(index_stack_offset, 2)
    scaled_index = (
        index_fingerprint
        if index_shift == 0
        else f"Shl({index_fingerprint},const:{index_shift})"
    )
    return f"deref:Add(Reference(global:{byte_addr:#x}),{scaled_index})"


@cython.ccall
def _indexed_deref_bridge_fingerprint_8616(node: Any, operand: Any) -> object:
    bridged: object
    codegen: object
    if not isinstance(operand, CIndexedVariable):
        return None
    base = _strip_validation_casts(_dynamic_tail_validation_getattr_8616(operand, "variable", None))
    index = _strip_validation_casts(_dynamic_tail_validation_getattr_8616(operand, "index", None))
    if isinstance(base, CUnaryOp) and base.op == "Reference":
        base = _strip_validation_casts(base.operand)
    base_var = _dynamic_tail_validation_getattr_8616(base, "variable", None) if isinstance(base, CVariable) else None
    index_value = _c_constant_int_value(index)
    codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
    if not (isinstance(base_var, SimStackVariable) and isinstance(index_value, int) and codegen is not None):
        return None
    bridged = _stack_canonicalization_bridges_8616(codegen).get(("indexed_deref", id(base_var), index_value))
    if not isinstance(bridged, int):
        return None
    return _canonical_or_unresolved_stack_fingerprint_8616(
        bridged,
        codegen,
        source="indexed_deref_bridge",
        node=node,
    )


@cython.ccall
def _runtime_segment_helper_name_8616(node: CFunctionCall) -> object:
    tags = _dynamic_tail_validation_getattr_8616(node, "tags", None)
    marker_name = tags.get("inertia_x86_16_runtime_segment_helper") if isinstance(tags, dict) else None
    if isinstance(marker_name, str):
        return marker_name
    callee = normalize_callee_name_8616(_dynamic_tail_validation_getattr_8616(node, "callee_target", None))
    if isinstance(callee, str):
        return callee
    callee_func = _dynamic_tail_validation_getattr_8616(node, "callee_func", None)
    callee = normalize_callee_name_8616(_dynamic_tail_validation_getattr_8616(callee_func, "name", None))
    if isinstance(callee, str):
        return callee
    return None


@cython.ccall
def _runtime_segment_helper_args_8616(node: CFunctionCall) -> object:
    args = tuple(_dynamic_tail_validation_getattr_8616(node, "args", ()) or ())
    name = _runtime_segment_helper_name_8616(node)
    if name in {"MEM_U8", "MEM_U16", "MEM_U32"}:
        return args if len(args) == 1 else None
    if len(args) != 2:
        return None
    return args[0], args[1]


@cython.ccall
def _is_runtime_segment_helper_call_8616(node: CFunctionCall) -> cython.bint:
    name = _runtime_segment_helper_name_8616(node)
    return name in {"SEG_U8", "SEG_U16", "SEG_U32", "MK_FP", "SEG_PTR", "MEM_U8", "MEM_U16", "MEM_U32"}


def _runtime_segment_linear_fingerprint_8616(
    seg_expr: object, off_expr: object, project: object
) -> str:
    """Canonicalize a segmented runtime-helper address as a linear fingerprint."""
    seg_fp: object
    seg_fp = next(
        (
            f"reg:{segment_name}"
            for segment_name in iter(("cs", "ds", "es", "ss"))
            if _is_register_expr_8616(seg_expr, project, segment_name)
        ),
        None,
    )
    if seg_fp is None:
        seg_fp = _expr_fingerprint(seg_expr, project)
    stripped_off = _strip_validation_casts(off_expr)
    if isinstance(stripped_off, CBinaryOp) and stripped_off.op in {"Add", "Sub"}:
        off_parts = _additive_term_parts_8616(
            _flatten_additive_terms_8616(stripped_off),
            project,
        )
        return f"Add(Mul({seg_fp},const:16),{','.join(off_parts)})"
    off_fp = _expr_fingerprint(off_expr, project)
    return f"Add(Mul({seg_fp},const:16),{off_fp})"


@cython.ccall
def _runtime_segment_helper_fingerprint_8616(node: CFunctionCall, project: object) -> object:
    args: object
    name: object
    name = _runtime_segment_helper_name_8616(node)
    args = _runtime_segment_helper_args_8616(node)
    if name is None or args is None:
        return None
    if name in {"MEM_U8", "MEM_U16", "MEM_U32"} and len(args) == 1:
        address = _strip_validation_casts(args[0])
        if isinstance(address, CUnaryOp) and address.op == "Reference":
            return _expr_fingerprint(address.operand, project)
        return f"Dereference({_expr_fingerprint(address, project)})"
    seg_expr, off_expr = args
    linear = _runtime_segment_linear_fingerprint_8616(seg_expr, off_expr, project)
    if name in {"MK_FP", "SEG_PTR"}:
        return linear
    if name in {"SEG_U8", "SEG_U16", "SEG_U32"}:
        return f"Dereference({linear})"
    return None


@cython.ccall
def _runtime_segment_helper_location_8616(node: CFunctionCall, project: object) -> object:
    args: object
    near_pointer: object
    pointer_location: object
    runtime_segment_name: object
    name = _runtime_segment_helper_name_8616(node)
    args = _runtime_segment_helper_args_8616(node)
    if name in {"MEM_U8", "MEM_U16", "MEM_U32"} and args is not None and len(args) == 1:
        return f"deref:{_expr_fingerprint(args[0], project)}"
    if name not in {"SEG_U8", "SEG_U16", "SEG_U32"} or args is None:
        return None
    seg_expr, off_expr = args
    near_pointer = _near_pointer_arg_from_offset_expr_8616(off_expr)
    if near_pointer is not None:
        codegen = _dynamic_tail_validation_getattr_8616(node, "codegen", None)
        pointer_location = _near_pointer_arg_location_fingerprint_8616(near_pointer, 0, codegen)
        if pointer_location is not None:
            return pointer_location
    if isinstance(seg_expr, CVariable):
        variable = _dynamic_tail_validation_getattr_8616(seg_expr, "variable", None)
        runtime_segment_name = runtime_segment_name_for_variable_8616(variable)
        if runtime_segment_name is not None:
            off_value = _c_constant_int_value(off_expr)
            if isinstance(off_value, int):
                return f"deref:{runtime_segment_name}:{off_value:#x}"
        if isinstance(variable, SimRegisterVariable):
            seg_name = _register_name(project, variable.reg)
            off_value = _c_constant_int_value(off_expr)
            if isinstance(off_value, int):
                return f"deref:{seg_name}:{off_value:#x}"
    return f"deref:{_runtime_segment_linear_fingerprint_8616(seg_expr, off_expr, project)}"


@cython.ccall
def _near_pointer_arg_from_offset_expr_8616(expr: object) -> CVariable | None:
    expr = _strip_validation_casts(expr)
    if isinstance(expr, CVariable):
        return expr
    if not isinstance(expr, CBinaryOp) or expr.op != "Add":
        return None
    lhs = expr.lhs
    rhs = expr.rhs
    if _c_constant_int_value(lhs) == 0:
        return _near_pointer_arg_from_offset_expr_8616(rhs)
    if _c_constant_int_value(rhs) == 0:
        return _near_pointer_arg_from_offset_expr_8616(lhs)
    return None
