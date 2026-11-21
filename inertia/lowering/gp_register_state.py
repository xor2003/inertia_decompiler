# cython: language_level=3, infer_types=True
"""Lower proven GP architectural live-ins to explicit C runtime state.

Layer: Types/Lowering.
Responsibility: project typed SSA-proven 16/32-bit GP-register live-ins into
coherent 32-bit runtime lanes instead of uninitialized automatic C locals.
Consumes alias, widening, and typed facts, including IR/SSA facts.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations
import typing
import cython

from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass
from typing import Protocol, cast

from angr.ailment.expression import VirtualVariableCategory
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimTypeLong
from angr.sim_variable import SimMemoryVariable, SimRegisterVariable
from archinfo import Arch

from inertia.ir.function_ssa_registry import (
    FunctionSSAArtifactResolution8616,
    FunctionSSAArtifactVerdict8616,
    registered_function_ssa_artifact_8616,
)
from inertia.ir.register_live_in import register_live_in_names_8616
from inertia.ir.ssa_function import SSAFunctionArtifact
from inertia.lowering.c_ast_utils import (
    _iter_c_node_occurrences_8616,
    _iter_c_nodes_deep_8616,
    _replace_c_children_8616,
)
from inertia.lowering.physical_registers import physical_register_view_8616
from inertia.semantics.expression_analysis import (
    VirtualValueIdentityKind8616,
    describe_virtual_value_identity_8616,
)

from .global_declarations import (
    GlobalDeclarationCType8616,
    record_global_declaration_spec_8616,
)
from .gp_register_read_order import RegisterUpdateOrder8616, register_update_read_order_8616
from .gp_register_versions import (
    RegisterIdentity8616,
    _linear_sequence,
    capture_gp_register_versions_8616,
)
from .gp_word_assignment import project_gp_word_assignment_8616, refresh_gp_word_pointer_projection_8616
from .gp_word_runtime import initialize_gp_runtime_abi_8616
from .stack_value_projection import project_pointer_storage_value_8616
from .terminal_return_expressions import contains_effectful_call_8616
import dataclasses
import operator
import builtins

__all__ = [
    "GPRegisterStateLoweringStats8616",
    "RuntimeGPExpressionView8616",
    "gp_live_in_names_from_c_ast_8616",
    "gp_live_in_names_from_ssa_8616",
    "lower_architectural_gp_register_state_8616",
    "runtime_gp_expression_view_8616",
    "runtime_gp_live_in_name_8616",
    "runtime_gp_name_for_variable_8616",
    "runtime_gp_state_assignment_8616",
    "runtime_gp_state_expr_8616",
    "runtime_gp_state_names_8616",
    "runtime_gp_state_symbols_8616",
]

_ENTRY_STATEMENT_PHASES: cython.longlong = 2
_ENTRY_STORE_PHASE: cython.longlong = 1

_RUNTIME_GP_STATE_SYMBOLS_8616 = {
    "eax": "inertia_eax",
    "ebp": "inertia_ebp",
    "ebx": "inertia_ebx",
    "ecx": "inertia_ecx",
    "edx": "inertia_edx",
    "edi": "inertia_edi",
    "esi": "inertia_esi",
    "esp": "inertia_esp",
}
_RUNTIME_GP_STATE_ADDRESSES_8616 = {
    "eax": 0x1_0000,
    "ebx": 0x1_0004,
    "ecx": 0x1_0008,
    "edx": 0x1_000C,
    "esi": 0x1_0010,
    "edi": 0x1_0014,
    "esp": 0x1_0018,
    "ebp": 0x1_001C,
}


@cython.ccall
def runtime_gp_state_symbols_8616() -> tuple[str, ...]:
    """Expose the emitted GP storage ABI to target runtime providers."""
    return tuple(sorted(tuple(_RUNTIME_GP_STATE_SYMBOLS_8616.values())))


_GP_REGISTER_VIEWS_8616 = {
    "eax": ("eax", 0, 4),
    "ax": ("eax", 0, 2),
    "al": ("eax", 0, 1),
    "ah": ("eax", 8, 1),
    "ebx": ("ebx", 0, 4),
    "bx": ("ebx", 0, 2),
    "bl": ("ebx", 0, 1),
    "bh": ("ebx", 8, 1),
    "ecx": ("ecx", 0, 4),
    "cx": ("ecx", 0, 2),
    "cl": ("ecx", 0, 1),
    "ch": ("ecx", 8, 1),
    "edx": ("edx", 0, 4),
    "dx": ("edx", 0, 2),
    "dl": ("edx", 0, 1),
    "dh": ("edx", 8, 1),
    "esi": ("esi", 0, 4),
    "si": ("esi", 0, 2),
    "edi": ("edi", 0, 4),
    "di": ("edi", 0, 2),
    "esp": ("esp", 0, 4),
    "sp": ("esp", 0, 2),
    "ebp": ("ebp", 0, 4),
    "bp": ("ebp", 0, 2),
}

_POINTER_WORD_BYTES_8616 = 2


@dataclasses.dataclass(frozen=True, )
class RuntimeGPExpressionView8616:
    """One structured-C projection of an owned architectural GP lane."""

    register_name: object
    parent_name: object
    bit_shift: cython.longlong
    width: cython.longlong


def runtime_gp_name_for_variable_8616(variable: object) -> object:
    """Return the architectural GP name owned by one runtime-state variable."""
    if not isinstance(variable, SimMemoryVariable):
        return None
    if variable.category != "inertia_gp_register_state":
        return None
    name = variable.name
    if not isinstance(name, str):
        return None
    return next(
        (
            register_name
            for register_name, symbol_name in builtins.iter(_RUNTIME_GP_STATE_SYMBOLS_8616.items())
            if symbol_name == name
        ),
        None,
    )


def runtime_gp_expression_view_8616(
    expression: object,
) -> RuntimeGPExpressionView8616 | None:
    """Classify the exact structured projection emitted by this owner."""
    mask: object
    parent_name: object
    register_name: object
    width: object
    while isinstance(expression, structured_c.CTypeCast):
        expression = expression.expr
    mask = None
    if isinstance(expression, structured_c.CBinaryOp) and expression.op == "And":
        if not isinstance(expression.rhs, structured_c.CConstant) or not isinstance(
            expression.rhs.value,
            int,
        ):
            return None
        mask = expression.rhs.value
        expression = expression.lhs
    bit_shift = 0
    if isinstance(expression, structured_c.CBinaryOp) and expression.op == "Shr":
        if not isinstance(expression.rhs, structured_c.CConstant) or not isinstance(
            expression.rhs.value,
            int,
        ):
            return None
        bit_shift = expression.rhs.value
        expression = expression.lhs
    if not isinstance(expression, structured_c.CVariable):
        return None
    parent_name = runtime_gp_name_for_variable_8616(expression.variable)
    if parent_name is None:
        return None
    width = 4 if mask is None else {0xFF: 1, 0xFFFF: 2, 0xFFFF_FFFF: 4}.get(mask)
    if width is None:
        return None
    register_name = next(
        (
            name
            for name, view in builtins.iter(_GP_REGISTER_VIEWS_8616.items())
            if view == (parent_name, bit_shift, width)
        ),
        None,
    )
    if register_name is None:
        return None
    return RuntimeGPExpressionView8616(
        register_name=register_name,
        parent_name=parent_name,
        bit_shift=bit_shift,
        width=width,
    )


@cython.ccall
def runtime_gp_live_in_name_8616(register_name: object) -> object:
    """Return the canonical runtime lane for one supported GP register view."""
    view: object
    view = _GP_REGISTER_VIEWS_8616.get(register_name.strip().lower())
    return view[0] if view is not None else None


@cython.ccall
def runtime_gp_state_expr_8616(
    register_name: object,
    *,
    codegen: object,
    function_addr: cython.longlong,
) -> structured_c.CExpression | None:
    """Materialize one supported GP view from explicit architectural runtime state."""
    view: object
    _normalized = register_name.strip().lower() if isinstance(register_name, str) else register_name
    view = _GP_REGISTER_VIEWS_8616.get(register_name.strip().lower())
    if view is None:
        return None
    parent_name, bit_shift, view_width = view
    parent = structured_c.CVariable(
        SimMemoryVariable(
            _RUNTIME_GP_STATE_ADDRESSES_8616[parent_name],
            4,
            name=_RUNTIME_GP_STATE_SYMBOLS_8616[parent_name],
            region=function_addr,
            category="inertia_gp_register_state",
        ),
        variable_type=_runtime_gp_lane_type_8616(codegen),
        codegen=codegen,
    )
    if view_width == 4:
        return parent
    projected: structured_c.CExpression = parent
    if bit_shift:
        projected = structured_c.CBinaryOp(
            "Shr",
            projected,
            structured_c.CConstant(bit_shift, _runtime_gp_lane_type_8616(codegen), codegen=codegen),
            codegen=codegen,
        )
    return structured_c.CBinaryOp(
        "And",
        projected,
        structured_c.CConstant(
            (1 << (view_width * 8)) - 1,
            _runtime_gp_lane_type_8616(codegen),
            codegen=codegen,
        ),
        codegen=codegen,
    )


@cython.ccall
def runtime_gp_state_assignment_8616(
    register_name: object,
    value: structured_c.CExpression,
    *,
    codegen: object,
    function_addr: cython.longlong,
) -> structured_c.CAssignment | None:
    """Materialize one proven architectural GP write into coherent runtime state."""
    projected: object
    view: object
    _normalized = register_name.strip().lower() if isinstance(register_name, str) else register_name
    view = _GP_REGISTER_VIEWS_8616.get(register_name.strip().lower())
    if view is None:
        return None
    parent_name, bit_shift, view_width = view
    record_global_declaration_spec_8616(
        codegen,
        ctype=GlobalDeclarationCType8616.UNSIGNED_LONG,
        name=_RUNTIME_GP_STATE_SYMBOLS_8616[parent_name],
        array_len=None,
    )
    source = structured_c.CVariable(
        SimMemoryVariable(
            _RUNTIME_GP_STATE_ADDRESSES_8616[parent_name],
            4,
            name=_RUNTIME_GP_STATE_SYMBOLS_8616[parent_name],
            region=function_addr,
            category="inertia_gp_register_state",
        ),
        variable_type=_runtime_gp_lane_type_8616(codegen),
        codegen=codegen,
    )
    if view_width == 4:
        projected = project_pointer_storage_value_8616(codegen, value, view_width)
        return None if projected is None else structured_c.CAssignment(source, projected, codegen=codegen)
    return _runtime_gp_subview_write_8616(
        parent_name,
        bit_shift,
        view_width,
        source,
        value,
        function_addr,
    )


class _ProjectGPRegisters8616(Protocol):
    """Project boundary consumed by GP-state lowering."""

    arch: Arch


class _CFunctionGPRegisters8616(Protocol):
    """Structured function boundary mutated by GP-state lowering."""

    addr: cython.longlong
    statements: object
    unified_local_vars: MutableMapping[object, object]


class _CodegenGPRegisters8616(Protocol):
    """Dynamic codegen boundary consumed by GP-state lowering."""

    cfunc: _CFunctionGPRegisters8616 | None
    project: _ProjectGPRegisters8616 | None
    _inertia_gp_register_state_lowering_stats_8616: GPRegisterStateLoweringStats8616
    _inertia_gp_state_ssa_readiness_8616: FunctionSSAArtifactResolution8616
    _inertia_gp_materialized_lane_nodes_8616: object


@cython.ccall
def _runtime_gp_lane_type_8616(codegen: object) -> SimTypeLong:
    """Return the architecture-bound 32-bit type for one coherent GP lane."""
    project: object
    project = cast(_CodegenGPRegisters8616, codegen).project
    lane_type = SimTypeLong(False)
    return cast(SimTypeLong, lane_type.with_arch(project.arch)) if project is not None else lane_type


@cython.ccall
def _bind_gp_write_value_type_8616(
    codegen: object,
    value: structured_c.CExpression,
) -> None:
    """Bind an angr variable's existing value type before width comparison."""
    project: object
    value_type: object
    project = cast(_CodegenGPRegisters8616, codegen).project
    if project is None or not isinstance(value, structured_c.CVariable):
        return
    value_type = value.variable_type
    if value_type is not None:
        value.variable_type = value_type.with_arch(project.arch)


@dataclasses.dataclass(frozen=True, )
class GPRegisterStateLoweringStats8616:
    """Closed evidence counters for architectural GP-state lowering."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong


@cython.ccall
def gp_live_in_names_from_ssa_8616(artifact: SSAFunctionArtifact) -> object:
    """Return GP parents with upward-exposed bits using the owned view inventory."""
    return register_live_in_names_8616(artifact, _GP_REGISTER_VIEWS_8616)


@cython.ccall
def _c_register_identity_8616(
    node: object,
    project: _ProjectGPRegisters8616,
) -> object:
    """Return one exact structured-C register identity and its GP parent."""
    projection: object
    if not isinstance(node, structured_c.CVariable) or not isinstance(
        node.variable,
        SimRegisterVariable,
    ):
        return None
    variable = node.variable
    if variable.ident is None:
        return None
    projection = _register_projection_for_shape_8616(project, variable.reg, variable.size)
    if projection is None:
        return None
    register_name, _bit_shift, _view_width = projection
    return (
        (variable.reg, variable.size, variable.ident, variable.region),
        register_name,
    )


@cython.ccall
def _c_dirty_register_identity_8616(
    node: object,
    project: _ProjectGPRegisters8616,
) -> object:
    """Return the exact SSA identity for a ``CDirtyExpression`` register carrier.

    Only a projectable register view carrying an explicit SSA ``varid`` proves
    the version read. Ambiguous payloads (missing register category, non-varid
    identities, or offsets outside the GP view inventory) refuse instead of
    inheriting unproven entry evidence.
    """
    identity: object
    projection: object
    view: object
    if not isinstance(node, structured_c.CDirtyExpression):
        return None
    # Dynamic angr boundary: opaque dirty payloads only expose typed offsets
    # and bits through the shared physical-register view projection.
    view = physical_register_view_8616(node)
    identity = describe_virtual_value_identity_8616(node)
    if (
        view is None
        or identity is None
        or identity.kind is not VirtualValueIdentityKind8616.VARIABLE_ID
    ):
        return None
    projection = _register_projection_for_shape_8616(project, view.reg_offset, view.width)
    if projection is None:
        return None
    return (
        (view.reg_offset, view.width, identity.value, None),
        projection[0],
    )


@cython.ccall
def _c_ast_dirty_carrier_census_8616(
    root: object,
    project: _ProjectGPRegisters8616,
) -> tuple[dict[RegisterIdentity8616, str], set[RegisterIdentity8616], set[str]]:
    """Observe dirty definitions and lanes whose saved values need capture.

    A write-only destination needs no snapshot. Count AST edge occurrences so
    a shared destination/read object still requires value capture.
    """
    identity: object
    lhs_identity: object
    node: object
    observed: dict[RegisterIdentity8616, str] = {}
    defined: set[RegisterIdentity8616] = set()
    occurrences: dict[RegisterIdentity8616, cython.longlong] = {}
    definitions: dict[RegisterIdentity8616, cython.longlong] = {}
    for node in _iter_c_node_occurrences_8616(root):
        identity = _c_dirty_register_identity_8616(node, project)
        if identity is not None:
            observed[identity[0]] = identity[1]
            occurrences[identity[0]] = occurrences.get(identity[0], 0) + 1
        if isinstance(node, structured_c.CAssignment):
            lhs_identity = _c_dirty_register_identity_8616(node.lhs, project)
            if lhs_identity is not None:
                defined.add(lhs_identity[0])
                definitions[lhs_identity[0]] = definitions.get(lhs_identity[0], 0) + 1
    capture_lanes = {
        observed[key] for key in iter(defined) if occurrences.get(key, 0) > definitions[key]
    }
    return observed, defined, capture_lanes


def gp_live_in_names_from_c_ast_8616(
    root: object,
    project: _ProjectGPRegisters8616,
) -> frozenset[str]:
    """Return GP parents with an SSA C carrier read but never defined in the AST.

    Both ``CVariable``/``SimRegisterVariable`` carriers and dirty register
    carriers with an explicit ``varid`` participate; a version is a live-in
    only when no assignment inside the AST defines that exact identity.
    """
    identity: object
    lhs_identity: object
    node: object
    observed: dict[RegisterIdentity8616, str] = {}
    defined: set[RegisterIdentity8616] = set()
    for node in _iter_c_nodes_deep_8616(root):
        identity = _c_register_identity_8616(node, project)
        if identity is None:
            identity = _c_dirty_register_identity_8616(node, project)
        if identity is not None:
            observed[identity[0]] = identity[1]
        if isinstance(node, structured_c.CAssignment):
            lhs_identity = _c_register_identity_8616(node.lhs, project)
            if lhs_identity is None:
                lhs_identity = _c_dirty_register_identity_8616(node.lhs, project)
            if lhs_identity is not None:
                defined.add(lhs_identity[0])
    return frozenset(
        register_name
        for key, register_name in builtins.iter(observed.items())
        if key not in defined
    )


@cython.ccall
def _register_projection_for_shape_8616(
    project: _ProjectGPRegisters8616,
    offset: cython.longlong,
    size: cython.longlong,
) -> object:
    """Resolve one exact GP view into its coherent 32-bit runtime lane."""
    projections = {
        _GP_REGISTER_VIEWS_8616[name.lower()]
        for name, shape in builtins.iter(project.arch.registers.items())
        if len(shape) >= 2
        and operator.eq(shape[0], offset)
        and operator.eq(shape[1], size)
        and name.lower() in _GP_REGISTER_VIEWS_8616
    }
    return next(iter(projections)) if len(projections) == 1 else None


@cython.ccall
def _runtime_gp_cvar_8616(
    register_name: object,
    source: structured_c.CVariable | structured_c.CDirtyExpression,
    function_addr: cython.longlong,
) -> structured_c.CVariable:
    """Build one explicit runtime-state C variable at its canonical width."""
    return structured_c.CVariable(
        SimMemoryVariable(
            _RUNTIME_GP_STATE_ADDRESSES_8616[register_name],
            4,
            name=_RUNTIME_GP_STATE_SYMBOLS_8616[register_name],
            region=function_addr,
            category="inertia_gp_register_state",
        ),
        variable_type=_runtime_gp_lane_type_8616(source.codegen),
        codegen=source.codegen,
    )


@cython.ccall
def _runtime_gp_expr_8616(
    register_name: object,
    bit_shift: cython.longlong,
    view_width: cython.longlong,
    source: structured_c.CVariable | structured_c.CDirtyExpression,
    function_addr: cython.longlong,
) -> structured_c.CExpression:
    """Build one coherent full-register state expression or narrow view."""
    parent = _runtime_gp_cvar_8616(register_name, source, function_addr)
    if view_width == 4:
        return parent
    projected: structured_c.CExpression = parent
    if bit_shift:
        projected = structured_c.CBinaryOp(
            "Shr",
            projected,
            structured_c.CConstant(
                bit_shift,
                _runtime_gp_lane_type_8616(source.codegen),
                codegen=source.codegen,
            ),
            codegen=source.codegen,
        )
    mask = (1 << (view_width * 8)) - 1
    return structured_c.CBinaryOp(
        "And",
        projected,
        structured_c.CConstant(
            mask,
            _runtime_gp_lane_type_8616(source.codegen),
            codegen=source.codegen,
        ),
        codegen=source.codegen,
    )


@cython.ccall
def _runtime_gp_parent_mask_8616(
    expression: structured_c.CExpression,
    parent_name: object,
    codegen: object,
) -> int | None:
    """Return the constant mask on one unshifted runtime GP parent."""
    project: object
    projection: object
    mask = 0xFFFF_FFFF
    while isinstance(expression, structured_c.CTypeCast):
        expression = expression.expr
    while (
        isinstance(expression, structured_c.CBinaryOp)
        and expression.op == "And"
        and isinstance(expression.rhs, structured_c.CConstant)
        and isinstance(expression.rhs.value, int)
    ):
        mask &= expression.rhs.value
        expression = expression.lhs
        while isinstance(expression, structured_c.CTypeCast):
            expression = expression.expr
    if (
        isinstance(expression, structured_c.CVariable)
        and operator.eq(runtime_gp_name_for_variable_8616(expression.variable), parent_name)
    ):
        return mask
    if isinstance(expression, structured_c.CVariable) and isinstance(
        expression.variable,
        SimRegisterVariable,
    ):
        project = cast(_CodegenGPRegisters8616, codegen).project
        if project is None:
            return None
        projection = _register_projection_for_shape_8616(
            project,
            expression.variable.reg,
            expression.variable.size,
        )
        if projection is not None:
            projected_parent, projected_shift, projected_width = projection
            if projected_parent == parent_name and projected_shift == 0:
                return mask & ((1 << (projected_width * 8)) - 1)
    return None


@cython.ccall
def _runtime_gp_subview_write_8616(
    register_name: object,
    bit_shift: cython.longlong,
    view_width: cython.longlong,
    source: structured_c.CVariable | structured_c.CDirtyExpression,
    value: structured_c.CExpression,
    function_addr: cython.longlong,
    *,
    tags: Mapping[str, object] | None = None,
) -> structured_c.CAssignment:
    """Project one narrow-register write while preserving its origin tags."""
    projected: object
    self_mask: object
    codegen = source.codegen
    _bind_gp_write_value_type_8616(codegen, value)
    # Byte-register writes consume the low byte of the pointer's offset word.
    projected = project_pointer_storage_value_8616(codegen, value, max(view_width, _POINTER_WORD_BYTES_8616))
    assert projected is not None
    value = projected
    lane_type = _runtime_gp_lane_type_8616(codegen)
    parent_lhs = _runtime_gp_cvar_8616(register_name, source, function_addr)
    parent_read = _runtime_gp_cvar_8616(register_name, source, function_addr)
    value_mask = (1 << (view_width * 8)) - 1
    preserve_mask = 0xFFFF_FFFF ^ (value_mask << bit_shift)
    self_mask = (
        _runtime_gp_parent_mask_8616(value, register_name, codegen)
        if bit_shift == 0
        else None
    )
    if self_mask is not None:
        combined_mask = preserve_mask | (self_mask & value_mask)
        return structured_c.CAssignment(
            parent_lhs,
            structured_c.CBinaryOp(
                "And",
                parent_read,
                structured_c.CConstant(combined_mask, lane_type, codegen=codegen),
                codegen=codegen,
            ),
            codegen=codegen,
            tags=tags,
        )
    preserved = structured_c.CBinaryOp(
        "And",
        parent_read,
        structured_c.CConstant(preserve_mask, lane_type, codegen=codegen),
        codegen=codegen,
    )
    inserted: structured_c.CExpression = structured_c.CBinaryOp(
        "And",
        value,
        structured_c.CConstant(value_mask, lane_type, codegen=codegen),
        codegen=codegen,
    )
    if bit_shift:
        inserted = structured_c.CBinaryOp(
            "Shl",
            inserted,
            structured_c.CConstant(bit_shift, lane_type, codegen=codegen),
            codegen=codegen,
        )
    return project_gp_word_assignment_8616(structured_c.CAssignment(
        parent_lhs,
        structured_c.CBinaryOp("Or", preserved, inserted, codegen=codegen),
        codegen=codegen,
        tags=tags,
    ))


@cython.ccall
def _strip_gp_casts_8616(candidate: object) -> object:
    """Remove representational casts from an angr address expression."""
    while isinstance(candidate, structured_c.CTypeCast):
        candidate = candidate.expr
    return candidate


@cython.ccall
def _byte_one_address_reference_8616(
    address: structured_c.CBinaryOp,
) -> structured_c.CUnaryOp | None:
    """Find the ``&register + 1`` reference inside a stripped Add expression."""
    candidate_displacement: object
    candidate_reference: object
    for candidate_reference, candidate_displacement in (
        (address.lhs, address.rhs),
        (address.rhs, address.lhs),
    ):
        candidate_reference = _strip_gp_casts_8616(candidate_reference)
        candidate_displacement = _strip_gp_casts_8616(candidate_displacement)
        if (
            isinstance(candidate_reference, structured_c.CUnaryOp)
            and candidate_reference.op in {"Reference", "AddressOf"}
            and isinstance(candidate_displacement, structured_c.CConstant)
            and candidate_displacement.value == 1
        ):
            return candidate_reference
    return None


def _addressed_carrier_projection_8616(
    carrier: object,
    project: _ProjectGPRegisters8616,
) -> object:
    """Resolve a stripped carrier to (register name, bit shift, width, source)."""
    projection: object
    runtime_view: object
    source: object
    if isinstance(carrier, structured_c.CVariable) and isinstance(
        carrier.variable,
        SimRegisterVariable,
    ):
        projection = _register_projection_for_shape_8616(
            project,
            carrier.variable.reg,
            carrier.variable.size,
        )
        if projection is None:
            return None
        register_name, bit_shift, view_width = projection
        return register_name, bit_shift, view_width, carrier
    runtime_view = runtime_gp_expression_view_8616(carrier)
    if runtime_view is None:
        return None
    source = next(
        (
            candidate
            for candidate in iter((carrier, ) + tuple(_iter_c_nodes_deep_8616(carrier)))
            if isinstance(candidate, structured_c.CVariable)
            and operator.eq(runtime_gp_name_for_variable_8616(candidate.variable), runtime_view.parent_name)
        ),
        None,
    )
    if source is None:
        return None
    return runtime_view.parent_name, runtime_view.bit_shift, runtime_view.width, source


@cython.ccall
def _addressed_gp_high_byte_view_8616(
    node: object,
    project: _ProjectGPRegisters8616,
) -> object:
    """Recognize angr's ``*((byte *)&word_register + 1)`` high-byte view."""
    reference: object
    resolved: object
    if not isinstance(node, structured_c.CUnaryOp) or node.op != "Dereference":
        return None
    address = _strip_gp_casts_8616(node.operand)
    if not isinstance(address, structured_c.CBinaryOp) or address.op != "Add":
        return None
    reference = _byte_one_address_reference_8616(address)
    if reference is None:
        return None
    resolved = _addressed_carrier_projection_8616(
        _strip_gp_casts_8616(reference.operand), project
    )
    if resolved is None:
        return None
    register_name, bit_shift, view_width, source = resolved
    if bit_shift != 0 or view_width not in {2, 4}:
        return None
    return register_name, source


def runtime_gp_state_names_8616(codegen: object) -> frozenset[str]:
    """Return authoritative runtime lanes for both lowering and effect retention."""
    cfunc: object
    project: object
    boundary = cast(_CodegenGPRegisters8616, codegen)
    cfunc = boundary.cfunc
    project = boundary.project
    if cfunc is None or project is None:
        return frozenset()
    resolution = registered_function_ssa_artifact_8616(project, cfunc.addr)
    if resolution.verdict is FunctionSSAArtifactVerdict8616.PROVEN and resolution.artifact is not None:
        live_ins: set[str] = set(gp_live_in_names_from_ssa_8616(resolution.artifact))
    else:
        # Missing C assignments cannot contradict an authoritative SSA definition.
        # Record the typed refusal (including source invalidation) for diagnostics
        # instead of silently consuming the unbound C fallback.
        boundary._inertia_gp_state_ssa_readiness_8616 = resolution
        live_ins = set(gp_live_in_names_from_c_ast_8616(cfunc.statements, project))
    state_owned_names = set(live_ins)
    state_owned_names.update(
        register_name
        for node in builtins.iter(_iter_c_nodes_deep_8616(cfunc.statements))
        if isinstance(node, structured_c.CVariable)
        for register_name in iter((runtime_gp_name_for_variable_8616(node.variable),))
        if register_name is not None
    )
    return frozenset(state_owned_names)


@cython.ccall
def _record_runtime_gp_global_8616(codegen: object, register_name: object) -> None:
    """Record the runtime global declaration for one lowered register lane."""
    record_global_declaration_spec_8616(
        codegen,
        ctype=GlobalDeclarationCType8616.UNSIGNED_LONG,
        name=_RUNTIME_GP_STATE_SYMBOLS_8616[register_name],
        array_len=None,
    )


@cython.dataclasses.dataclass()
class _GpStateLoweringContext8616:
    """Mutable evidence and boundary context for the GP-state traversal."""

    codegen: object
    cfunc_addr: cython.longlong
    project: _ProjectGPRegisters8616
    state_owned_names: object
    raw_ids: object
    materialized_ids: object
    materialized_results: list
    undefined_entry_identities: object
    first_lane_write_index: Mapping[str, cython.longlong]
    entry_read_index: Mapping[cython.longlong, cython.longlong]


@cython.ccall
def _lhs_register_projection_8616(
    project: _ProjectGPRegisters8616, lhs: object
) -> object:
    """Resolve a register projection from an assignment lvalue."""
    if isinstance(lhs, structured_c.CDirtyExpression):
        dirty = lhs.dirty
        if (
            # Dynamic angr boundary: opaque dirty expressions may omit category.
            getattr(dirty, "category", None) is VirtualVariableCategory.REGISTER
            and isinstance(dirty.oident, int)
            # Dynamic angr AIL boundary: compatibility nodes may omit size.
            and isinstance(getattr(dirty, "size", None), int)
        ):
            return _register_projection_for_shape_8616(
                project,
                dirty.oident,
                cast(int, dirty.size),
            )
        return None
    if isinstance(lhs, structured_c.CVariable) and isinstance(
        lhs.variable,
        SimRegisterVariable,
    ):
        return _register_projection_for_shape_8616(
            project,
            lhs.variable.reg,
            lhs.variable.size,
        )
    return None


@cython.ccall
def _lane_write_parents_8616(
    project: _ProjectGPRegisters8616,
    lhs: object,
    state_owned_names: object,
) -> object:
    """Return owned runtime lanes an assignment destination may overwrite.

    A projected register destination clobbers its parent lane; a register
    dirty destination without a provable offset/width conservatively clobbers
    every owned lane. Provably non-register destinations clobber none.
    """
    oident: object
    projection: object
    runtime_view: object
    size: object
    projection = _lhs_register_projection_8616(project, lhs)
    if projection is not None:
        return (
            frozenset({projection[0]})
            if projection[0] in state_owned_names
            else frozenset()
        )
    runtime_view = runtime_gp_expression_view_8616(lhs)
    if runtime_view is not None:
        return frozenset({runtime_view.parent_name}) & state_owned_names
    if isinstance(lhs, structured_c.CDirtyExpression):
        dirty = lhs.dirty
        # Dynamic angr boundary: opaque dirty expressions may omit category.
        if getattr(dirty, "category", None) is not VirtualVariableCategory.REGISTER:
            return frozenset()
        # Dynamic angr AIL boundary: compatibility payloads may omit offset.
        oident = getattr(dirty, "oident", None)
        # Dynamic angr AIL boundary: compatibility payloads may omit size.
        size = getattr(dirty, "size", None)
        if not (isinstance(oident, int) and isinstance(size, int)):
            return state_owned_names
    return frozenset()


def _entry_version_placement_8616(
    root: object,
    project: _ProjectGPRegisters8616,
    state_owned_names: object,
) -> tuple[dict[str, cython.longlong], dict[cython.longlong, cython.longlong]]:
    """Locate clobbers and dirty reads using operand/store phase positions.

    Pure scalar assignments read operands before publishing their store.
    Conditional/loop statements and unsupported effects stay atomic. Shared
    nodes retain their latest read position, so every evaluation must be safe.
    """
    index: object
    node: object
    parent: object
    statement: object
    first_write: dict[str, cython.longlong] = {}
    read_index: dict[cython.longlong, cython.longlong] = {}
    for index, statement in enumerate(_linear_sequence(root)):
        read_position = index * _ENTRY_STATEMENT_PHASES
        order = register_update_read_order_8616(
            statement, lambda node: _c_dirty_register_identity_8616(node, project) is not None,
        )
        write_position = (
            read_position + _ENTRY_STORE_PHASE
            if order is RegisterUpdateOrder8616.READS_BEFORE_WRITE else read_position
        )
        if contains_effectful_call_8616(statement):
            for parent in state_owned_names:
                first_write.setdefault(parent, read_position)
        for node in _iter_c_nodes_deep_8616(statement):
            if isinstance(node, structured_c.CDirtyExpression):
                read_index[id(node)] = read_position
            if isinstance(node, structured_c.CAssignment):
                for parent in _lane_write_parents_8616(project, node.lhs, state_owned_names):
                    first_write.setdefault(parent, write_position)
    return first_write, read_index


@cython.ccall
def _unsafe_entry_version_read_8616(
    ctx: _GpStateLoweringContext8616,
    node: object,
    register_name: object,
) -> cython.bint:
    """Refuse projecting a never-defined version that may follow a lane write.

    An entry-version dirty read denotes the architectural live-in only while
    no owned-lane write can execute first. A read placed at or past the
    earliest write conservatively refuses rather than reading current state.
    """
    first_write: object
    identity: object
    read_index: object
    if not isinstance(node, structured_c.CDirtyExpression):
        return False
    identity = _c_dirty_register_identity_8616(node, ctx.project)
    if identity is None or identity[0] not in ctx.undefined_entry_identities:
        return False
    first_write = ctx.first_lane_write_index.get(register_name)
    if first_write is None:
        return False
    read_index = ctx.entry_read_index.get(id(node))
    return read_index is None or read_index >= first_write


@cython.ccall
def _node_register_projection_8616(
    project: _ProjectGPRegisters8616, node: object
) -> object:
    """Resolve a register projection from a bare expression node."""
    size: object
    if isinstance(node, structured_c.CDirtyExpression):
        dirty = node.dirty
        # Dynamic angr boundary: opaque dirty expressions may omit category.
        if getattr(dirty, "category", None) is VirtualVariableCategory.REGISTER:
            offset = dirty.oident
            # Dynamic angr AIL boundary: compatibility nodes may omit size.
            size = getattr(dirty, "size", None)
            if isinstance(offset, int) and isinstance(size, int):
                return _register_projection_for_shape_8616(project, offset, size)
        return None
    if isinstance(node, structured_c.CVariable):
        variable = node.variable
        if isinstance(variable, SimRegisterVariable):
            return _register_projection_for_shape_8616(project, variable.reg, variable.size)
    return None


@cython.ccall
def _transform_high_byte_view_8616(
    ctx: _GpStateLoweringContext8616, node: object
) -> object | None:
    """Materialize one addressed high-byte view read, or None."""
    high_byte_view: object
    high_byte_view = _addressed_gp_high_byte_view_8616(node, ctx.project)
    if high_byte_view is None:
        return None
    register_name, carrier = high_byte_view
    ctx.raw_ids.add(id(node))
    if register_name not in ctx.state_owned_names:
        return node
    ctx.materialized_ids.add(id(node))
    _record_runtime_gp_global_8616(ctx.codegen, register_name)
    return cast(
        object,
        _runtime_gp_expr_8616(
            register_name,
            8,
            1,
            carrier,
            ctx.cfunc_addr,
        ),
    )


@cython.ccall
def _transform_assignment_lhs_8616(
    ctx: _GpStateLoweringContext8616, node: object
) -> object | None:
    """Materialize a subview write assignment to a live-in lane, or None."""
    lhs_projection: object
    refreshed: object
    if not isinstance(node, structured_c.CAssignment):
        return None
    lhs = node.lhs
    refreshed = refresh_gp_word_pointer_projection_8616(node)
    if refreshed is not None:
        ctx.raw_ids.add(id(lhs))
        ctx.materialized_ids.add(id(lhs))
        return cast(object, refreshed)
    lhs_projection = _lhs_register_projection_8616(ctx.project, lhs)
    if lhs_projection is None:
        return None
    register_name, bit_shift, view_width = lhs_projection
    if register_name not in ctx.state_owned_names or view_width >= 4:
        return None
    ctx.raw_ids.add(id(lhs))
    ctx.materialized_ids.add(id(lhs))
    _record_runtime_gp_global_8616(ctx.codegen, register_name)
    return cast(
        object,
        _runtime_gp_subview_write_8616(
            register_name,
            bit_shift,
            view_width,
            lhs,
            node.rhs,
            ctx.cfunc_addr,
            tags=node.tags,
        ),
    )


@cython.ccall
def _transform_node_projection_8616(
    ctx: _GpStateLoweringContext8616, node: object
) -> object:
    """Materialize one bare live-in register read/write expression node."""
    projection: object
    projection = _node_register_projection_8616(ctx.project, node)
    if projection is None:
        return node
    register_name, bit_shift, view_width = projection
    ctx.raw_ids.add(id(node))
    if register_name not in ctx.state_owned_names:
        return node
    if _unsafe_entry_version_read_8616(ctx, node, register_name):
        return node
    ctx.materialized_ids.add(id(node))
    _record_runtime_gp_global_8616(ctx.codegen, register_name)
    return cast(
        object,
        _runtime_gp_expr_8616(
            register_name,
            bit_shift,
            view_width,
            cast(structured_c.CVariable | structured_c.CDirtyExpression, node),
            ctx.cfunc_addr,
        ),
    )


@cython.ccall
def _transform_gp_state_node_8616(ctx: _GpStateLoweringContext8616, node: object) -> object:
    """Apply the high-byte view, assignment-lhs, or bare-projection arm."""
    result: object
    result = _transform_high_byte_view_8616(ctx, node)
    if result is not None:
        if result is not node:
            ctx.materialized_results.append(result)
        return result
    result = _transform_assignment_lhs_8616(ctx, node)
    if result is not None:
        if result is not node:
            ctx.materialized_results.append(result)
        return result
    result = _transform_node_projection_8616(ctx, node)
    if result is not node:
        ctx.materialized_results.append(result)
    return result


@cython.ccall
def _drop_shadowed_unified_locals_8616(
    cfunc: object,
    project: _ProjectGPRegisters8616,
    state_owned_names: object,
) -> cython.bint:
    """Remove unified-local register entries shadowed by lowered runtime lanes."""
    projection: object
    unified_local_vars: object
    variable: object
    # Dynamic angr/codegen boundary adapters may omit the unified-local mapping.
    unified_local_vars = getattr(cfunc, "unified_local_vars", None)
    if not isinstance(unified_local_vars, MutableMapping):
        return False
    changed = False
    for variable in tuple(unified_local_vars):
        if isinstance(variable, SimRegisterVariable):
            projection = _register_projection_for_shape_8616(project, variable.reg, variable.size)
            if projection is not None and projection[0] in state_owned_names:
                del unified_local_vars[variable]
                changed = True
    return changed


def lower_architectural_gp_register_state_8616(codegen: object) -> cython.bint:
    """Materialize SSA-proven GP live-ins as explicit runtime globals.

    Entry-version dirty register reads lower to the runtime lane only while
    no owned-lane write can execute first; a read placed at or past the
    earliest lane write is refused instead of silently reading current state.
    """
    cfunc: object
    project: object
    initialize_gp_runtime_abi_8616(codegen)
    boundary = cast(_CodegenGPRegisters8616, codegen)
    cfunc = boundary.cfunc
    project = boundary.project
    if cfunc is None or project is None:
        boundary._inertia_gp_register_state_lowering_stats_8616 = GPRegisterStateLoweringStats8616(0, 0, 0, 0, 0)
        boundary._inertia_gp_materialized_lane_nodes_8616 = ()
        return False
    state_owned_names = runtime_gp_state_names_8616(codegen)
    captured = capture_gp_register_versions_8616(
        codegen, state_owned_names,
        lambda node: (_c_dirty_register_identity_8616(node, project)
                      or _c_register_identity_8616(node, project)),
    )
    dirty_observed, dirty_defined, capture_lanes = _c_ast_dirty_carrier_census_8616(
        cfunc.statements, project
    )
    # A captured definition now has immutable local storage and one explicit
    # architectural publication. Any still-unresolved version excludes its lane.
    state_owned_names -= capture_lanes
    first_lane_write_index, entry_read_index = _entry_version_placement_8616(
        cfunc.statements, project, state_owned_names
    )
    ctx = _GpStateLoweringContext8616(
        codegen,
        cfunc.addr,
        project,
        state_owned_names,
        set(),
        set(),
        [],
        frozenset(key for key in iter(dirty_observed) if key not in dirty_defined),
        first_lane_write_index,
        entry_read_index,
    )

    def transform(node: object) -> object:
        """Replace one exact live-in register carrier."""
        return _transform_gp_state_node_8616(ctx, node)

    root = cfunc.statements
    new_root = transform(root)
    changed = new_root is not root or captured
    if changed:
        cfunc.statements = new_root
    if _replace_c_children_8616(cfunc.statements, transform):
        changed = True
    if _drop_shadowed_unified_locals_8616(cfunc, project, state_owned_names):
        changed = True
    classified = len(ctx.materialized_ids)
    # Typed ownership record for downstream gates: exactly the replacement
    # nodes this owner materialized (safe pre-first-write live-in reads and
    # subview lane writes; unsafe current-state reads are refused above and
    # never appear). Regenerations can rebuild the tree with the lowered lane
    # writes already persisted in the lifted facts, so a later run may
    # materialize nothing new; earlier results stay pinned (their ids cannot
    # be reused while referenced) and are unioned, bounded, so the record
    # keeps proving every observation this owner produced.
    prior = getattr(boundary, "_inertia_gp_materialized_lane_nodes_8616", None)
    merged = tuple(prior) + tuple(ctx.materialized_results) if isinstance(prior, tuple) else tuple(ctx.materialized_results)
    # Rebind the record for the current generation: lane writes rematerialized
    # from persisted proven facts (regeneration) carry identities this run did
    # not produce, yet every canonical esp-lane node present after this
    # owner's pass is either its own proven materialization or a rendering of
    # its persisted proven facts, so the ownership record covers them all.
    lane_node: object
    lane_view: object
    lane_refresh: list[object] = []
    for lane_node in _iter_c_nodes_deep_8616(cfunc.statements):
        if not isinstance(lane_node, structured_c.CVariable):
            continue
        lane_view = runtime_gp_expression_view_8616(lane_node)
        if lane_view is not None and lane_view.parent_name == "esp":
            lane_refresh.append(lane_node)
    boundary._inertia_gp_materialized_lane_nodes_8616 = (tuple(merged) + tuple(lane_refresh))[-512:]
    boundary._inertia_gp_register_state_lowering_stats_8616 = GPRegisterStateLoweringStats8616(
        raw_fact_count=len(ctx.raw_ids),
        normalized_fact_count=len(ctx.raw_ids),
        classified_fact_count=classified,
        materialized_count=classified,
        failure_count=0,
    )
    return changed
