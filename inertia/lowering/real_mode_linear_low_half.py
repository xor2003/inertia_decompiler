# cython: language_level=3, infer_types=True
"""Low-half rebinding and wide call-return reconciliation over C variable identities.

Layer: Types/Lowering.
Responsibility: compare stack C variables by offset, width and semantic identity, rebind low-half reads
to the wide variable and reconcile materialized wide call-return assignments.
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
from collections.abc import Mapping
from dataclasses import field

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_variable import SimMemoryVariable, SimRegisterVariable, SimStackVariable

from .call_return_bridge_projection import word_call_bridge_projection_8616
from .call_stack_input_contracts import call_stack_context_layout_8616, call_stack_value_size_8616
from .call_stack_value_uses import CallStackValueUse8616
from .condition_stack_operands import materialize_typed_condition_stack_operand_8616
from .real_mode_linear_contracts import (
    AngrProjectValue,
    DirectStackMoveExpressionOp8616,
    DirectStackMoveFact8616,
    DirectStackMoveSourceKind8616,
    DirectStackUpdateOp8616,
    StructuredAstValue,
    StructuredCIntrinsic8616,
    StructuredCodegenValue,
    _boundary_tuple_8616,
)
from .real_mode_linear_expressions import (
    _apply_preferred_stack_cvar_name_8616,
    _iter_structured_c_nodes_8616,
    _strip_casts_8616,
    _type_size_bytes_8616,
)
from .real_mode_linear_matchers import _statement_ins_addr_8616
from .real_mode_linear_stack_cvars import (
    _direct_stack_update_op_name_8616,
    _ensure_stack_cvar_has_identifier_8616,
    _expr_contains_function_call_8616,
    _expr_has_binary_op_8616,
    _expr_has_structured_c_intrinsic_8616,
    _function_call_name_8616,
    _function_call_target_addr_8616,
    _function_call_target_matches_8616,
    _node_has_instruction_address_8616,
    _stack_cvar_size_matches_8616,
    _structured_c_intrinsic_8616,
)
from .register_variable_identity import register_cvar_name_8616 as _cvar_register_name_8616
from .semantic_cast import CSemanticCast8616
from .stack_lowering_from_facts import _canonical_stack_offset_8616, _stack_object_name
from .stack_variable_coordinates import machine_bp_offset_for_stack_variable_8616


@cython.ccall
def _stack_cvar_ast_usage_count_8616(codegen: StructuredAstValue, cvar: StructuredAstValue) -> cython.longlong:
    """Count uses of a stack C variable in the current AST."""
    cache: object
    cached: object
    node_id: object
    root: object
    target_id: object
    node: object
    target_id = _stack_cvar_identity_8616(cvar)
    if target_id is None:
        return 0
    target_offset, target_size = target_id
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if root is None:
        return 0
    cache = getattr(codegen, "_inertia_stack_cvar_ast_usage_count_cache_8616", None)
    if not isinstance(cache, dict):
        cache = {}
        with contextlib.suppress(Exception):
            codegen._inertia_stack_cvar_ast_usage_count_cache_8616 = cache
    cache_key = (id(root), target_offset, target_size)
    cached = cache.get(cache_key)
    if isinstance(cached, int):
        return cached
    count = 0
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CVariable):
            continue
        node_id = _stack_cvar_identity_8616(node)
        if node_id is None:
            continue
        node_offset, node_size = node_id
        if node_offset == target_offset and _stack_cvar_size_matches_8616(node_size, target_size):
            count += 1
    cache[cache_key] = count
    return count


@cython.ccall
def _stack_cvar_matches_offset_width_8616(cvar: StructuredAstValue, offset: cython.longlong, width: cython.longlong) -> cython.bint:
    stack_id: object
    stack_id = _stack_cvar_identity_8616(cvar)
    if stack_id is None:
        return False
    stack_offset, stack_size = stack_id
    if stack_offset != offset:
        return False
    return not isinstance(stack_size, int) or stack_size <= 0 or stack_size >= width


@cython.ccall
def _stack_update_cvar_candidates_from_registry_8616(
    codegen: StructuredAstValue,
    offset: cython.longlong,
    width: cython.longlong,
    seen_candidate_ids: object,
    candidates: object,
) -> None:
    """Collect same-offset/width cvar candidates from variables_in_use."""
    size: object
    variables_in_use: object
    cvar: object
    variable: object
    variables_in_use = getattr(getattr(codegen, "cfunc", None), "variables_in_use", None)
    if not isinstance(variables_in_use, dict):
        return
    for variable, cvar in tuple(variables_in_use.items()):
        if not isinstance(variable, SimStackVariable) or getattr(variable, "base", None) != "bp":
            continue
        if operator.ne(_canonical_stack_offset_8616(machine_bp_offset_for_stack_variable_8616(codegen, variable)), offset):
            continue
        size = getattr(variable, "size", None)
        if not isinstance(size, int) or operator.ne(size, width):
            continue
        if isinstance(cvar, structured_c.CVariable):
            _apply_preferred_stack_cvar_name_8616(cvar, offset, codegen)
            _ensure_stack_cvar_has_identifier_8616(codegen, cvar, offset)
            usage_count = _stack_cvar_ast_usage_count_8616(codegen, cvar)
            exact_size = int(isinstance(size, int) and operator.eq(size, width))
            seen_candidate_ids.add(id(cvar))
            candidates.append((usage_count, exact_size, cvar))


@cython.ccall
def _stack_update_cvar_candidates_from_ast_8616(
    codegen: StructuredAstValue,
    offset: cython.longlong,
    width: cython.longlong,
    seen_candidate_ids: object,
    candidates: object,
) -> None:
    """Collect same-offset/width cvar candidates still present in the AST."""
    root: object
    node: object
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if root is None:
        return
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CVariable) or id(node) in seen_candidate_ids:
            continue
        variable = node.variable
        if not isinstance(variable, SimStackVariable) or variable.base != "bp":
            continue
        stack_size = variable.size
        bp_offset = machine_bp_offset_for_stack_variable_8616(codegen, variable)
        if operator.ne(_canonical_stack_offset_8616(bp_offset), offset) or stack_size != width:
            continue
        _apply_preferred_stack_cvar_name_8616(node, offset, codegen)
        _ensure_stack_cvar_has_identifier_8616(codegen, node, offset)
        usage_count = _stack_cvar_ast_usage_count_8616(codegen, node)
        exact_size = int(isinstance(stack_size, int) and stack_size == width)
        seen_candidate_ids.add(id(node))
        candidates.append((usage_count, exact_size, node))


@cython.ccall
def _record_stack_owner_candidate_8616(
    codegen: StructuredAstValue,
    offset: cython.longlong,
    width: cython.longlong,
    require_wider_owner: cython.bint,
    candidate: StructuredAstValue,
    stack_size: StructuredAstValue,
    seen_candidate_ids: object,
    candidates: object,
) -> None:
    """Score and record one same-base owner cvar candidate."""
    if not isinstance(candidate, structured_c.CVariable) or not isinstance(stack_size, int):
        return
    if stack_size < width or (require_wider_owner and stack_size == width):
        return
    if id(candidate) in seen_candidate_ids:
        return
    seen_candidate_ids.add(id(candidate))
    _apply_preferred_stack_cvar_name_8616(candidate, offset, codegen)
    _ensure_stack_cvar_has_identifier_8616(codegen, candidate, offset)
    candidates.append(
        (
            int(stack_size == width),
            _stack_cvar_ast_usage_count_8616(codegen, candidate),
            stack_size,
            candidate,
        )
    )


@cython.ccall
def _stack_owner_candidates_8616(
    codegen: StructuredAstValue,
    offset: cython.longlong,
    width: cython.longlong,
    require_wider_owner: cython.bint,
) -> object:
    """Collect ranked owner candidates from the registry and the live AST."""
    root: object
    stack_identity: object
    variables_in_use: object
    cvar: object
    node: object
    variable: object
    candidates: list[tuple[cython.longlong, cython.longlong, cython.longlong, StructuredAstValue]] = []
    seen_candidate_ids: set[cython.longlong] = set()

    variables_in_use = getattr(getattr(codegen, "cfunc", None), "variables_in_use", None)
    if isinstance(variables_in_use, dict):
        for variable, cvar in tuple(variables_in_use.items()):
            if not isinstance(variable, SimStackVariable) or variable.base != "bp":
                continue
            if operator.ne(_canonical_stack_offset_8616(machine_bp_offset_for_stack_variable_8616(codegen, variable)), offset):
                continue
            _record_stack_owner_candidate_8616(
                codegen, offset, width, require_wider_owner,
                cvar, variable.size, seen_candidate_ids, candidates,
            )

    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if root is not None:
        for node in _iter_structured_c_nodes_8616(root):
            if not isinstance(node, structured_c.CVariable):
                continue
            stack_identity = _stack_cvar_identity_8616(node)
            if stack_identity is None or operator.ne(stack_identity[0], offset):
                continue
            _record_stack_owner_candidate_8616(
                codegen, offset, width, require_wider_owner,
                node, stack_identity[1], seen_candidate_ids, candidates,
            )
    return candidates


def _resolve_existing_direct_stack_owner_cvar_8616(
    codegen: StructuredAstValue,
    offset: cython.longlong,
    width: cython.longlong,
    *,
    require_wider_owner: cython.bint = False,
) -> StructuredAstValue | None:
    """Resolve an existing stack object that owns a same-base access range."""
    candidates = _stack_owner_candidates_8616(codegen, offset, width, require_wider_owner)
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[:3], reverse=True)
    return candidates[0][3]


@cython.ccall
def _is_same_stack_update_assignment_8616(
    stmt: StructuredAstValue,
    cvar: StructuredAstValue,
    delta: cython.longlong,
    source_expr: StructuredAstValue,
    operation: DirectStackUpdateOp8616 = DirectStackUpdateOp8616.ARITHMETIC,
) -> cython.bint:
    if not isinstance(stmt, structured_c.CAssignment):
        return False
    if not _same_stack_cvar_8616(stmt.lhs, cvar):
        return False
    rhs = _strip_casts_8616(stmt.rhs)
    if not isinstance(rhs, structured_c.CBinaryOp):
        return False
    op_name = _direct_stack_update_op_name_8616(operation, delta)
    if operator.ne(rhs.op, op_name):
        return False
    if not _same_stack_cvar_8616(rhs.lhs, cvar):
        return False
    return _same_stack_move_rhs_8616(rhs.rhs, source_expr)


@cython.ccall
def _stack_cvar_identity_8616(cvar: StructuredAstValue) -> object:
    """Return one CVariable's machine-BP identity and storage width."""
    size: object
    variable_codegen: object
    if not isinstance(cvar, structured_c.CVariable):
        return None
    variable = cvar.variable
    if not isinstance(variable, SimStackVariable) or getattr(variable, "base", None) != "bp":
        return None
    try:
        variable_codegen = cvar.codegen
    except AttributeError:
        variable_codegen = None
    offset = _canonical_stack_offset_8616(
        machine_bp_offset_for_stack_variable_8616(variable_codegen, variable)
        if variable_codegen is not None
        else variable.offset
    )
    if not isinstance(offset, int):
        return None
    size = getattr(variable, "size", None)
    if not isinstance(size, int) or size <= 0:
        type_size = _type_size_bytes_8616(cvar.variable_type, default=0)
        size = type_size if isinstance(type_size, int) and type_size > 0 else None
    return offset, size if isinstance(size, int) else None


@cython.ccall
def _structured_cvar_names_8616(cvar: StructuredAstValue) -> frozenset[str]:
    name: object
    obj: object
    names: set[str] = set()
    for obj in (
        cvar,
        getattr(cvar, "variable", None),
        getattr(cvar, "unified_variable", None),
    ):
        name = getattr(obj, "name", None)
        if isinstance(name, str) and name and not name.startswith(("vvar_", "tmp_", "ir_")):
            names.add(name)
    return frozenset(names)


def _generated_stack_cvar_names_8616(cvar: StructuredAstValue) -> frozenset[str]:
    stack_id: object
    stack_id = _stack_cvar_identity_8616(cvar)
    if stack_id is None:
        return frozenset()
    offset, _size = stack_id
    names = set(_structured_cvar_names_8616(cvar))
    with contextlib.suppress(Exception):
        names.add(_stack_object_name(offset))
    return frozenset(name for name in iter(names) if isinstance(name, str) and name)


@cython.ccall
def _same_stack_cvar_8616(lhs: StructuredAstValue, rhs: StructuredAstValue) -> cython.bint:
    lhs_id: object
    rhs_id: object
    lhs = _strip_casts_8616(lhs)
    rhs = _strip_casts_8616(rhs)
    if isinstance(lhs, structured_c.CIndexedVariable) and isinstance(rhs, structured_c.CIndexedVariable):
        return _same_stack_cvar_8616(lhs.variable, rhs.variable) and _same_stack_move_rhs_8616(
            lhs.index, rhs.index
        )
    if isinstance(lhs, structured_c.CIndexedVariable) or isinstance(rhs, structured_c.CIndexedVariable):
        return False
    if isinstance(lhs, structured_c.CVariableField) and isinstance(rhs, structured_c.CVariableField):
        return _same_stack_move_rhs_8616(lhs, rhs)
    lhs_id = _stack_cvar_identity_8616(lhs)
    rhs_id = _stack_cvar_identity_8616(rhs)
    if lhs_id is not None and rhs_id is not None:
        return operator.eq(lhs_id, rhs_id)
    if lhs_id is None and rhs_id is None:
        return False

    stack_cvar = lhs if lhs_id is not None else rhs
    other_cvar = rhs if lhs_id is not None else lhs
    generated_names = _generated_stack_cvar_names_8616(stack_cvar)
    if not generated_names:
        return False
    return bool(generated_names & _structured_cvar_names_8616(other_cvar))


@cython.ccall
def _same_stack_low_half_cvar_8616(lhs: StructuredAstValue, rhs: StructuredAstValue) -> cython.bint:
    lhs_id: object
    rhs_id: object
    lhs_id = _stack_cvar_identity_8616(_strip_casts_8616(lhs))
    rhs_id = _stack_cvar_identity_8616(_strip_casts_8616(rhs))
    if lhs_id is None or rhs_id is None:
        return False
    lhs_offset, lhs_size = lhs_id
    rhs_offset, rhs_size = rhs_id
    return (
        lhs_offset == rhs_offset and isinstance(lhs_size, int) and isinstance(rhs_size, int) and 0 < lhs_size < rhs_size
    )


@cython.dataclasses.dataclass
class _LowHalfRebinder8616:
    """Rebind proven low-half reads of a widened stack object to the wide object."""

    wide_cvar: StructuredAstValue
    seen: object
    changed_count: cython.longlong = 0

    @cython.ccall
    def transform(self, node: StructuredAstValue) -> StructuredAstValue:
        """Replace matching low-half reads with a typed wide-owner projection."""
        projected: object
        if node is self.wide_cvar:
            return node
        if isinstance(node, structured_c.CVariable) and _same_stack_low_half_cvar_8616(
            node, self.wide_cvar
        ):
            projected = materialize_typed_condition_stack_operand_8616(
                getattr(self.wide_cvar, "codegen", None),
                base="bp",
                offset=int(getattr(node.variable, "offset", 0)),
                size=2,
                storage_size=4,
                name=str(getattr(self.wide_cvar, "name", "stack")),
                signed=False,
                preferred=self.wide_cvar,
            )
            if projected is not None:
                self.changed_count += 1
                return projected
        return node

    @cython.ccall
    def visit(self, node: object) -> None:
        """Walk structured-C nodes and apply low-half rebinding."""
        if node is None or not type(node).__module__.startswith(
            "angr.analyses.decompiler.structured_codegen"
        ):
            return
        node_id = id(node)
        if node_id in self.seen:
            return
        self.seen.add(node_id)
        self._visit_attr_children_8616(node)
        self._visit_condition_pairs_8616(node)

    @cython.ccall
    def _visit_attr_children_8616(self, node: StructuredAstValue) -> None:
        """Transform and recurse into each child-bearing attribute."""
        value: object
        attr: object
        index: object
        item: object
        for attr in (
            "statements",
            "rhs",
            "operand",
            "expr",
            "stmts",
            "init",
            "initializer",
            "condition",
            "cond",
            "args",
            "iftrue",
            "iffalse",
            "iteration",
            "iterator",
            "body",
            "else_node",
        ):
            if not hasattr(node, attr):
                continue
            with contextlib.suppress(Exception):
                value = getattr(node, attr)
                if isinstance(value, list):
                    for index, item in enumerate(tuple(value)):
                        replacement = self.transform(item)
                        if replacement is not item:
                            value[index] = replacement
                        self.visit(value[index])
                elif value is not None:
                    replacement = self.transform(value)
                    if replacement is not value:
                        setattr(node, attr, replacement)
                        value = replacement
                    self.visit(value)

    @cython.ccall
    def _visit_condition_pairs_8616(self, node: StructuredAstValue) -> None:
        """Transform and recurse into condition/body pairs."""
        condition_and_nodes: object
        body: object
        condition: object
        condition_and_nodes = getattr(node, "condition_and_nodes", None)
        if condition_and_nodes:
            new_pairs = []
            pair_changed = False
            for condition, body in tuple(condition_and_nodes):
                new_condition = self.transform(condition)
                new_body = self.transform(body)
                if new_condition is not condition or new_body is not body:
                    pair_changed = True
                self.visit(new_condition)
                self.visit(new_body)
                new_pairs.append((new_condition, new_body))
            if pair_changed:
                with contextlib.suppress(Exception):
                    node.condition_and_nodes = new_pairs


@cython.ccall
def _rebind_low_half_stack_reads_to_wide_cvar_8616(root: object, wide_cvar: object) -> cython.longlong:
    """Rebind proven low-half reads of a widened stack object to the wide object."""
    if root is None or wide_cvar is None:
        return 0
    rebinder = _LowHalfRebinder8616(wide_cvar=wide_cvar, seen=set())
    replacement_root = rebinder.transform(root)
    if replacement_root is not root:
        return rebinder.changed_count
    rebinder.visit(root)
    return rebinder.changed_count


@cython.ccall
def _sim_memory_identity_8616(variable: StructuredAstValue) -> object:
    """Return the memory-space identity for a SimMemoryVariable."""
    if isinstance(variable, SimMemoryVariable):
        addr = variable.addr
        if isinstance(addr, int):
            return ("mem", addr)
    return None


@cython.ccall
def _sim_register_identity_8616(variable: StructuredAstValue) -> object:
    """Return the register-space identity for a SimRegisterVariable."""
    if isinstance(variable, SimRegisterVariable):
        reg = variable.reg
        size = variable.size
        name = variable.name
        if isinstance(reg, int) and isinstance(size, int):
            return ("reg", (reg, size))
        if isinstance(name, str) and name:
            return ("reg-name", name)
    return None


@cython.ccall
def _sim_stack_identity_8616(variable: StructuredAstValue) -> object:
    """Return the stack-space identity for a SimStackVariable."""
    if isinstance(variable, SimStackVariable):
        offset = variable.offset
        size = variable.size
        if isinstance(offset, int) and isinstance(size, int):
            return ("stack", (_canonical_stack_offset_8616(offset), size))
        name = variable.name
        if isinstance(name, str) and name and not name.startswith(("vvar_", "tmp_", "ir_")):
            return ("name", name)
    return None


@cython.ccall
def _generic_name_identity_8616(
    variable: StructuredAstValue, node: StructuredAstValue
) -> object:
    """Return the name identity for a variable or its carrier node."""
    name = getattr(variable, "name", None) or node.name
    if isinstance(name, str) and name and not name.startswith(("vvar_", "tmp_", "ir_")):
        return ("name", name)
    return None


@cython.ccall
def _semantic_cvar_identity_8616(node: StructuredAstValue) -> object:
    identity: object
    variable: object
    node = _strip_casts_8616(node)
    identity = (
        _sim_memory_identity_8616(node)
        or _sim_register_identity_8616(node)
        or _sim_stack_identity_8616(node)
    )
    if identity is not None:
        return identity
    if not isinstance(node, structured_c.CVariable):
        return None
    variable = node.variable
    if variable is None:
        return None
    identity = _sim_memory_identity_8616(variable) or _sim_register_identity_8616(variable)
    if identity is not None:
        return identity
    return _generic_name_identity_8616(variable, node)


def _same_function_call_rhs_8616(
    lhs: StructuredAstValue, rhs: StructuredAstValue
) -> cython.bint:
    """Return whether two call expressions share callee and arguments."""
    lhs_name: object
    lhs_target: object
    rhs_name: object
    rhs_target: object
    lhs_target = _function_call_target_addr_8616(lhs)
    rhs_target = _function_call_target_addr_8616(rhs)
    if lhs_target is not None or rhs_target is not None:
        same_callee = (
            lhs_target is not None
            and rhs_target is not None
            and operator.eq(lhs_target, rhs_target)
        )
    else:
        lhs_name = _function_call_name_8616(lhs)
        rhs_name = _function_call_name_8616(rhs)
        same_callee = (
            lhs_name is not None
            and rhs_name is not None
            and operator.eq(lhs_name, rhs_name)
        )
    return (
        same_callee
        and operator.eq(len(lhs.args), len(rhs.args))
        and all(
            _same_stack_move_rhs_8616(lhs_arg, rhs_arg)
            for lhs_arg, rhs_arg in builtins.iter(zip(lhs.args, rhs.args, strict=True))
        )
    )


@cython.ccall
def _same_stack_move_rhs_8616(lhs: StructuredAstValue, rhs: StructuredAstValue) -> cython.bint:
    if isinstance(lhs, CSemanticCast8616) or isinstance(
        rhs,
        CSemanticCast8616,
    ):
        if not isinstance(lhs, CSemanticCast8616) or not isinstance(
            rhs,
            CSemanticCast8616,
        ):
            return False
        lhs_type = lhs.dst_type
        rhs_type = rhs.dst_type
        return (
            type(lhs_type) is type(rhs_type)
            and operator.eq(getattr(lhs_type, "size", None), getattr(rhs_type, "size", None))
            and operator.eq(getattr(lhs_type, "signed", None), getattr(rhs_type, "signed", None))
            and _same_stack_move_rhs_8616(lhs.expr, rhs.expr)
        )
    lhs = _strip_casts_8616(lhs)
    rhs = _strip_casts_8616(rhs)
    if isinstance(lhs, structured_c.CFunctionCall) and isinstance(
        rhs,
        structured_c.CFunctionCall,
    ):
        return _same_function_call_rhs_8616(lhs, rhs)
    if isinstance(lhs, structured_c.CIndexedVariable) and isinstance(rhs, structured_c.CIndexedVariable):
        return _same_stack_move_rhs_8616(lhs.variable, rhs.variable) and (
            _same_stack_move_rhs_8616(lhs.index, rhs.index)
        )
    if isinstance(lhs, structured_c.CBinaryOp) and isinstance(rhs, structured_c.CBinaryOp):
        return (
            operator.eq(lhs.op, rhs.op)
            and _same_stack_move_rhs_8616(lhs.lhs, rhs.lhs)
            and _same_stack_move_rhs_8616(lhs.rhs, rhs.rhs)
        )
    if isinstance(lhs, structured_c.CUnaryOp) and isinstance(rhs, structured_c.CUnaryOp):
        return operator.eq(lhs.op, rhs.op) and _same_stack_move_rhs_8616(
            lhs.operand, rhs.operand
        )
    if isinstance(lhs, structured_c.CVariableField) and isinstance(rhs, structured_c.CVariableField):
        return (
            operator.eq(lhs.field.field, rhs.field.field)
            and operator.eq(lhs.field.offset, rhs.field.offset)
            and _same_stack_move_rhs_8616(lhs.variable, rhs.variable)
        )
    return _same_scalar_move_rhs_8616(lhs, rhs)


@cython.ccall
def _same_scalar_move_rhs_8616(lhs: StructuredAstValue, rhs: StructuredAstValue) -> cython.bint:
    """Return whether two leaf expressions carry the same scalar identity."""
    lhs_identity: object
    lhs_stack_id: object
    rhs_identity: object
    rhs_stack_id: object
    lhs_stack_id = _stack_cvar_identity_8616(lhs)
    rhs_stack_id = _stack_cvar_identity_8616(rhs)
    if lhs_stack_id is not None or rhs_stack_id is not None:
        return lhs_stack_id is not None and operator.eq(lhs_stack_id, rhs_stack_id)
    lhs_identity = _semantic_cvar_identity_8616(lhs)
    rhs_identity = _semantic_cvar_identity_8616(rhs)
    if lhs_identity is not None or rhs_identity is not None:
        return lhs_identity is not None and operator.eq(lhs_identity, rhs_identity)
    if isinstance(lhs, structured_c.CConstant) and isinstance(rhs, structured_c.CConstant):
        return bool(operator.eq(lhs.value, rhs.value))
    return lhs is rhs


def _is_control_statement_8616(stmt: StructuredAstValue) -> cython.bint:
    return any(hasattr(stmt, attr) for attr in iter(("condition_and_nodes", "body", "else_node", "iterator", "iteration")))


@cython.ccall
def _call_name_from_expr_8616(expr: StructuredAstValue) -> object:
    """Return the normalized helper name of a direct structured-C call."""
    callee: object
    expr = _strip_casts_8616(expr)
    if not isinstance(expr, structured_c.CFunctionCall):
        return None
    target = expr.callee_target
    if isinstance(target, str) and target.strip():
        return target.lstrip("_")
    callee = expr.callee_func
    name = callee.name if callee is not None else None
    return name.lstrip("_") if isinstance(name, str) and name.strip() else None


@cython.ccall
def _prune_wide_call_return_carriers_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue,
) -> cython.longlong:
    """Remove exact low-half call carriers consumed by a proven wide assignment."""
    node: object
    stmt: object
    if (
        fact.source_kind is not DirectStackMoveSourceKind8616.WIDE_CALL_RETURN_STACK_ARITH
        or not isinstance(fact.source_call_ins_addr, int)
        or not isinstance(fact.source_call_name, str)
    ):
        return 0
    removed = 0
    expected_call_name = fact.source_call_name.lstrip("_")
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CStatements):
            continue
        retained: list[StructuredAstValue] = []
        for stmt in node.statements:
            is_exact_carrier = (
                isinstance(stmt, structured_c.CAssignment)
                and _node_has_instruction_address_8616(
                    stmt,
                    project,
                    fact.source_call_ins_addr,
                )
                and (
                    _same_stack_cvar_8616(stmt.lhs, dst_cvar)
                    or _same_stack_low_half_cvar_8616(stmt.lhs, dst_cvar)
                )
                and operator.eq(_call_name_from_expr_8616(stmt.rhs), expected_call_name)
            )
            if is_exact_carrier:
                removed += 1
            else:
                retained.append(stmt)
        if operator.ne(len(retained), len(node.statements)):
            node.statements[:] = retained
    return removed


def _prune_wide_call_return_decomposition_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackMoveFact8616,
) -> cython.longlong:
    """Remove pure split-word assignments consumed by one proven wide operation."""
    node: object
    stmt: object
    if fact.source_kind is not DirectStackMoveSourceKind8616.WIDE_CALL_RETURN_STACK_ARITH:
        return 0
    low_arith_addr = fact.source_low_arith_ins_addr
    high_arith_addr = fact.source_high_arith_ins_addr
    low_store_addr = fact.ins_addr
    high_store_addr = fact.dst_high_ins_addr
    if (
        not isinstance(low_arith_addr, int)
        or not isinstance(high_arith_addr, int)
        or not isinstance(low_store_addr, int)
        or not isinstance(high_store_addr, int)
    ):
        return 0

    register_assignment_addrs = {
        low_arith_addr,
        high_arith_addr,
    }
    removed = 0
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CStatements):
            continue
        retained: list[StructuredAstValue] = []
        for stmt in node.statements:
            remove_assignment = False
            if isinstance(stmt, structured_c.CAssignment) and not _expr_contains_function_call_8616(stmt.rhs):
                lhs_variable = stmt.lhs.variable if isinstance(stmt.lhs, structured_c.CVariable) else None
                remove_assignment = (
                    isinstance(lhs_variable, SimRegisterVariable)
                    and any(
                        _node_has_instruction_address_8616(stmt, project, address)
                        for address in iter(register_assignment_addrs)
                    )
                ) or (
                    isinstance(lhs_variable, SimStackVariable)
                    and any(
                        _node_has_instruction_address_8616(stmt, project, address)
                        for address in iter((low_store_addr, high_store_addr))
                    )
                )
            if remove_assignment:
                removed += 1
            else:
                retained.append(stmt)
        if operator.ne(len(retained), len(node.statements)):
            node.statements[:] = retained
    return removed


@cython.ccall
def _wide_call_return_direct_call_8616(node: StructuredAstValue) -> StructuredAstValue | None:
    """Return the direct call carried by one expression or statement."""
    current = _strip_casts_8616(node)
    if isinstance(current, structured_c.CFunctionCall):
        return current
    if isinstance(current, structured_c.CExpressionStatement):
        return _wide_call_return_direct_call_8616(current.expr)
    if isinstance(current, structured_c.CAssignment):
        return _wide_call_return_direct_call_8616(current.rhs)
    return None


@cython.ccall
def _call_return_call_matches_fact_8616(
    node: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackMoveFact8616,
) -> cython.bint:
    """Match one call against the exact binary callsite and target evidence."""
    call: object
    if not isinstance(fact.source_call_ins_addr, int):
        return False
    call = _wide_call_return_direct_call_8616(node)
    if call is None:
        return False
    if not (
        _node_has_instruction_address_8616(node, project, fact.source_call_ins_addr)
        or _node_has_instruction_address_8616(call, project, fact.source_call_ins_addr)
    ):
        return False
    observed_name = _call_name_from_expr_8616(call)
    expected_name = fact.source_call_name.lstrip("_") if isinstance(fact.source_call_name, str) else None
    name_matches = (
        isinstance(observed_name, str)
        and isinstance(expected_name, str)
        and observed_name == expected_name
    )
    target_matches = (
        isinstance(fact.source_call_target, int)
        and _function_call_target_matches_8616(call, project, fact.source_call_target)
    )
    return name_matches or target_matches


@cython.ccall
def _wide_call_return_assignment_matches_fact_8616(
    node: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue,
) -> cython.bint:
    """Match one already-materialized wide assignment to its binary fact."""
    stack_identity: object
    call_candidate: object
    stack_candidate: object
    if (
        not isinstance(node, structured_c.CAssignment)
        or not _same_stack_cvar_8616(node.lhs, dst_cvar)
        or not isinstance(fact.source_offset, int)
    ):
        return False
    rhs = _strip_casts_8616(node.rhs)
    if not isinstance(rhs, structured_c.CBinaryOp) or operator.ne(rhs.op, DirectStackMoveExpressionOp8616.ADD.value):
        return False
    for call_candidate, stack_candidate in ((rhs.lhs, rhs.rhs), (rhs.rhs, rhs.lhs)):
        if not _call_return_call_matches_fact_8616(
            call_candidate,
            project,
            fact,
        ):
            continue
        stack_identity = _stack_cvar_identity_8616(_strip_casts_8616(stack_candidate))
        if stack_identity is None:
            continue
        stack_offset, stack_size = stack_identity
        if (
            operator.eq(stack_offset, _canonical_stack_offset_8616(fact.source_offset))
            and (not isinstance(stack_size, int) or stack_size >= fact.width)
        ):
            return True
    return False


@cython.ccall
def _saved_call_store_matches_8616(
    value: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackMoveFact8616,
) -> cython.bint:
    """Recognize a saved value without replacing the call or either SP write."""
    layout = call_stack_context_layout_8616(value, value_use=CallStackValueUse8616.VALUE)
    if layout is None or layout.call.args or fact.source_call_ins_addr is None:
        return False
    position = layout.marker.position
    if position is None or position.callsite_addr != fact.source_call_ins_addr:
        return False
    return (
        position.target_addr == fact.source_call_target
        and call_stack_value_size_8616(layout.call.type) == fact.width
        and _node_has_instruction_address_8616(layout.call, project, position.callsite_addr)
        and _function_call_target_matches_8616(layout.call, project, position.target_addr)
    )


@cython.ccall
def _zero_arg_call_return_assignment_matches_fact_8616(
    node: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue,
) -> cython.bint:
    """Match a direct assignment or its preserved call-carrier bridge."""
    bridge: object
    bridge = word_call_bridge_projection_8616(node)
    carrier, node = bridge if bridge is not None else (node, node)
    if not isinstance(node, structured_c.CAssignment) or not _same_stack_cvar_8616(
        node.lhs,
        dst_cvar,
    ):
        return False
    if isinstance(carrier, structured_c.CAssignment) and isinstance(
        carrier.rhs, structured_c.CMultiStatementExpression,
    ):
        return _saved_call_store_matches_8616(carrier.rhs, project, fact)
    call = _wide_call_return_direct_call_8616(carrier)
    return (
        isinstance(call, structured_c.CFunctionCall)
        and not call.args
        and _call_return_call_matches_fact_8616(carrier, project, fact)
    )


def _tree_has_zero_arg_call_return_assignment_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue,
) -> cython.bint:
    """Return whether the exact callsite-to-local assignment remains materialized."""
    return any(
        _zero_arg_call_return_assignment_matches_fact_8616(
            node,
            project,
            fact,
            dst_cvar,
        )
        for node in builtins.iter(_iter_structured_c_nodes_8616(root))
    )


@cython.dataclasses.dataclass
class _WideCallReturnReconciler8616:
    """Remove replay artifacts while retaining the proven wide assignment."""

    project: AngrProjectValue
    fact: DirectStackMoveFact8616
    dst_cvar: StructuredAstValue
    matching_assignment_ids: object
    retained_assignment_id: cython.longlong
    removed: cython.longlong = 0
    seen: object = field(default_factory=set)

    @cython.ccall
    def _is_replayed_call_carrier_8616(self, statement: StructuredAstValue) -> cython.bint:
        """Return whether one statement duplicates the consumed call result."""
        if not _call_return_call_matches_fact_8616(statement, self.project, self.fact):
            return False
        if isinstance(statement, structured_c.CAssignment):
            lhs = _strip_casts_8616(statement.lhs)
            return (
                _cvar_register_name_8616(lhs) == "ax"
                or _same_stack_cvar_8616(lhs, self.dst_cvar)
                or _same_stack_low_half_cvar_8616(lhs, self.dst_cvar)
            )
        return isinstance(
            statement,
            (structured_c.CExpressionStatement, structured_c.CFunctionCall),
        )

    @cython.ccall
    def visit(self, node: object) -> None:
        """Remove replay artifacts from mutable structured statement lists."""
        pairs: object
        statements: object
        _condition: object
        attr: object
        body: object
        statement: object
        if node is None or id(node) in self.seen:
            return
        self.seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            retained: list[StructuredAstValue] = []
            for statement in tuple(statements):
                duplicate_assignment = (
                    id(statement) in self.matching_assignment_ids
                    and operator.ne(id(statement), self.retained_assignment_id)
                )
                if duplicate_assignment or self._is_replayed_call_carrier_8616(statement):
                    self.removed += 1
                    continue
                retained.append(statement)
                self.visit(statement)
            statements[:] = retained
        for attr in ("body", "else_node"):
            self.visit(getattr(node, attr, None))
        pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                self.visit(body)


def _reconcile_materialized_wide_call_return_assignment_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue,
) -> tuple[cython.bint, cython.longlong]:
    """Keep one proven wide assignment and remove exact replay artifacts."""
    matching_assignment_ids = tuple(
        dict.fromkeys(
            id(node)
            for node in builtins.iter(_iter_structured_c_nodes_8616(root))
            if _wide_call_return_assignment_matches_fact_8616(
                node,
                project,
                fact,
                dst_cvar,
            )
        )
    )
    if not matching_assignment_ids:
        return False, 0
    reconciler = _WideCallReturnReconciler8616(
        project,
        fact,
        dst_cvar,
        matching_assignment_ids,
        matching_assignment_ids[0],
    )
    reconciler.visit(root)
    return True, reconciler.removed


@cython.ccall
def _direct_stack_move_materialized_ins_addrs_8616(codegen: StructuredCodegenValue) -> frozenset[cython.longlong]:
    value: object
    record: object
    evidence = getattr(codegen, "_inertia_direct_stack_move_evidence_8616", ()) or ()
    materialized: set[cython.longlong] = set()
    for record in evidence:
        if isinstance(record, Mapping):
            value = record.get("ins_addr")
        else:
            try:
                value = dict(record).get("ins_addr")
            except (TypeError, ValueError):
                continue
        if isinstance(value, int):
            materialized.add(value)
    return frozenset(materialized)


@cython.ccall
def _tree_has_assignment_for_instruction_addr_8616(
    root: StructuredAstValue, project: AngrProjectValue, ins_addr: cython.longlong
) -> cython.bint:
    node: object
    for node in _iter_structured_c_nodes_8616(root):
        if isinstance(node, structured_c.CAssignment) and _node_has_instruction_address_8616(node, project, ins_addr):
            return True
    return False


@cython.ccall
def _tree_has_stack_assignment_for_instruction_addr_8616(
    root: StructuredAstValue, project: StructuredAstValue, ins_addr: cython.longlong, dst_cvar: StructuredAstValue
) -> cython.bint:
    node: object
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CAssignment):
            continue
        if not _node_has_instruction_address_8616(node, project, ins_addr):
            continue
        if _same_stack_cvar_8616(node.lhs, dst_cvar):
            return True
    return False


@cython.ccall
def _direct_stack_move_fact_key_8616(fact: DirectStackMoveFact8616) -> tuple[StructuredAstValue, ...]:
    return (
        fact.dst_offset,
        fact.width,
        fact.source_kind,
        fact.source_register_offset,
        fact.source_value,
        fact.source_offset,
        fact.source_rhs_offset,
        fact.source_op,
        fact.source_immediate,
        fact.source_call_target,
        fact.source_call_name,
        fact.source_call_ins_addr,
        fact.source_call_return_contract,
        fact.source_low_arith_ins_addr,
        fact.source_high_arith_ins_addr,
        fact.dst_high_ins_addr,
        fact.source_segment_name,
        fact.source_global_displacement,
        fact.source_aggregate_base_offset,
        fact.source_displacement,
        fact.source_index_offset,
        fact.source_index_shift,
        fact.source_index_byte_scale,
        fact.source_access_width,
        fact.source_sign_extend,
        fact.dst_index_global_displacement,
        fact.dst_index_stack_offset,
        fact.dst_index_immediate,
        fact.dst_index_scale,
        fact.dst_index_byte_scale,
        fact.ins_addr,
    )


@cython.ccall
def _direct_stack_move_evidence_key_8616(record: StructuredAstValue) -> object:
    if isinstance(record, Mapping):
        values = record
    else:
        try:
            values = dict(record)
        except (TypeError, ValueError):
            return None
    if not isinstance(values.get("ins_addr"), int):
        return None
    return (
        values.get("dst_offset"),
        values.get("width"),
        values.get("source_kind"),
        values.get("source_register_offset"),
        values.get("source_value"),
        values.get("source_offset"),
        values.get("source_rhs_offset"),
        values.get("source_op"),
        values.get("source_immediate"),
        values.get("source_call_target"),
        values.get("source_call_name"),
        values.get("source_call_ins_addr"),
        values.get("source_call_return_contract"),
        values.get("source_low_arith_ins_addr"),
        values.get("source_high_arith_ins_addr"),
        values.get("dst_high_ins_addr"),
        values.get("source_segment_name"),
        values.get("source_global_displacement"),
        values.get("source_aggregate_base_offset"),
        values.get("source_displacement"),
        values.get("source_index_offset"),
        values.get("source_index_shift"),
        values.get("source_index_byte_scale", 1),
        values.get("source_access_width"),
        values.get("source_sign_extend"),
        values.get("dst_index_global_displacement"),
        values.get("dst_index_stack_offset"),
        values.get("dst_index_immediate"),
        values.get("dst_index_scale", 1),
        values.get("dst_index_byte_scale", 1),
        values.get("ins_addr"),
    )


@cython.ccall
def _direct_stack_move_materialized_fact_keys_8616(
    codegen: StructuredCodegenValue,
) -> frozenset[tuple[StructuredAstValue, ...]]:
    key: object
    record: object
    evidence = getattr(codegen, "_inertia_direct_stack_move_evidence_8616", ()) or ()
    materialized: set[tuple[StructuredAstValue, ...]] = set()
    for record in evidence:
        key = _direct_stack_move_evidence_key_8616(record)
        if key is not None:
            materialized.add(key)
    return frozenset(materialized)


@cython.ccall
def _record_direct_stack_move_evidence_8616(
    codegen: StructuredCodegenValue,
    fact: DirectStackMoveFact8616,
) -> None:
    """Persist one successfully materialized direct stack-move fact."""
    record = (
        ("dst_offset", fact.dst_offset),
        ("width", fact.width),
        ("source_kind", fact.source_kind),
        ("source_register_offset", fact.source_register_offset),
        ("source_value", fact.source_value),
        ("source_offset", fact.source_offset),
        ("source_rhs_offset", fact.source_rhs_offset),
        ("source_op", fact.source_op),
        ("source_immediate", fact.source_immediate),
        ("source_call_target", fact.source_call_target),
        ("source_call_name", fact.source_call_name),
        ("source_call_ins_addr", fact.source_call_ins_addr),
        ("source_call_return_contract", fact.source_call_return_contract),
        ("source_low_arith_ins_addr", fact.source_low_arith_ins_addr),
        ("source_high_arith_ins_addr", fact.source_high_arith_ins_addr),
        ("dst_high_ins_addr", fact.dst_high_ins_addr),
        ("source_segment_name", fact.source_segment_name),
        ("source_global_displacement", fact.source_global_displacement),
        ("source_aggregate_base_offset", fact.source_aggregate_base_offset),
        ("source_displacement", fact.source_displacement),
        ("source_index_offset", fact.source_index_offset),
        ("source_index_shift", fact.source_index_shift),
        ("source_index_byte_scale", fact.source_index_byte_scale),
        ("source_access_width", fact.source_access_width),
        ("source_sign_extend", fact.source_sign_extend),
        ("dst_index_global_displacement", fact.dst_index_global_displacement),
        ("dst_index_stack_offset", fact.dst_index_stack_offset),
        ("dst_index_immediate", fact.dst_index_immediate),
        ("dst_index_scale", fact.dst_index_scale),
        ("dst_index_byte_scale", fact.dst_index_byte_scale),
        ("ins_addr", fact.ins_addr),
    )
    evidence = _boundary_tuple_8616(
        getattr(codegen, "_inertia_direct_stack_move_evidence_8616", ()) or ()
    )
    codegen._inertia_direct_stack_move_evidence_8616 = tuple(
        dict.fromkeys((*evidence, record))
    )


@cython.ccall
def _tree_has_materialized_signed_idiv_remainder_8616(
    root: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue,
) -> cython.bint:
    """Recognize an evidence-backed signed-IDIV assignment after carrier use."""
    node: object
    if fact.source_kind is not DirectStackMoveSourceKind8616.SIGNED_IDIV_REMAINDER:
        return False
    instruction_addrs = {
        address
        for address in iter((fact.source_call_ins_addr, fact.ins_addr))
        if isinstance(address, int)
    }
    if not instruction_addrs:
        return False
    destination_identity = _stack_cvar_identity_8616(dst_cvar)
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CAssignment):
            continue
        if _statement_ins_addr_8616(node) not in instruction_addrs:
            continue
        if operator.ne(_stack_cvar_identity_8616(node.lhs), destination_identity):
            continue
        if _expr_has_binary_op_8616(node.rhs, DirectStackMoveExpressionOp8616.MOD):
            return True
    return False


def _signed_idiv_insert_expression_8616(
    stmt: StructuredAstValue,
) -> object:
    """Return (assignment, expression) when the statement is an INSERT artifact."""
    assignment: object
    assignment = stmt if isinstance(stmt, structured_c.CAssignment) else None
    if assignment is not None:
        expression = assignment.rhs
    elif isinstance(stmt, structured_c.CExpressionStatement):
        expression = stmt.expr
    elif isinstance(stmt, structured_c.CFunctionCall):
        expression = stmt
    else:
        return None
    if not _expr_has_structured_c_intrinsic_8616(
        expression,
        StructuredCIntrinsic8616.INSERT,
    ):
        return None
    if _expr_has_binary_op_8616(
        expression,
        DirectStackMoveExpressionOp8616.MOD,
    ):
        return None
    if assignment is None and any(
        isinstance(candidate, structured_c.CFunctionCall)
        and _structured_c_intrinsic_8616(candidate)
        is not StructuredCIntrinsic8616.INSERT
        for candidate in builtins.iter(_iter_structured_c_nodes_8616(expression))
    ):
        return None
    return assignment, expression
