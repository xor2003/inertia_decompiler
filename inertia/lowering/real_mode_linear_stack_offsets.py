# cython: language_level=3, infer_types=True
"""Stack-offset resolution for linear segment:offset stack accesses.

Layer: Types/Lowering.
Responsibility: resolve the BP offset of a linear stack access from named segment bases, assignment maps,
virtual and dirty SP carriers, inferred vvar carrier deltas and the binary stack-probe
fallback.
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
import operator
import os
from dataclasses import field
from typing import Any, cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimTypeInt
from angr.sim_variable import SimRegisterVariable, SimStackVariable

from inertia.alias.alias_model_impl import AliasStorageFacts, _StackSlotIdentity
from inertia.lowering.c_ast_utils import _iter_c_statement_nodes_8616

from .gp_register_state import runtime_gp_expression_view_8616
from .real_mode_linear_contracts import (
    _SEGMENT_REGISTER_NAMES_8616,
    _STACK_CARRIER_DELTA_SOURCE_PRIORITY_8616,
    _UNRESOLVED_STACK_OFFSET_8616,
    AngrProjectValue,
    StackCarrierDeltaSource8616,
    StructuredAstValue,
    StructuredCodegenValue,
    _dirty_reg_offset_8616,
    log,
)
from .real_mode_linear_expressions import (
    _bp_stack_abi_argument_region_offsets_8616,
    _bp_stack_arg_offsets_8616,
    _constant_value_8616,
    _flatten_signed_terms_8616,
    _infer_varid_carrier_delta_8616,
    _is_stack_base_placeholder_8616,
    _iter_structured_c_nodes_8616,
    _known_bp_stack_offsets_8616,
    _record_assignment_key_8616,
    _record_cvar_lhs_8616,
    _stack_base_bp_bias_8616,
    _stack_bindings_from_codegen_8616,
    _strip_casts_8616,
    _typed_stack_probe_return_facts_8616,
)
from .segment_register_state import runtime_segment_name_for_variable_8616
from .stack_address_coordinates import machine_bp_offset_for_native_anchor_8616
from .stack_lowering_from_facts import _canonical_stack_offset_8616
from .stack_storage_evidence import alias_proves_stack_range_8616
from .stack_variable_coordinates import machine_bp_offset_for_stack_variable_8616


@cython.ccall
def _positive_bp_stack_access_has_arg_evidence_8616(
    codegen: StructuredAstValue, offset: cython.longlong, width: int | None
) -> cython.bint:
    """Return whether a positive BP offset is proven as an argument slot."""
    if not isinstance(offset, int) or offset <= 2:
        return True
    return (
        offset in _bp_stack_arg_offsets_8616(codegen)
        or offset in _known_bp_stack_offsets_8616(codegen)
        or _has_stack_storage_evidence_for_displacement_8616(codegen, offset, width)
    )


@cython.ccall
def _segment_base_name_8616(
    node: StructuredAstValue, project: AngrProjectValue, codegen: StructuredCodegenValue = None
) -> object:
    """Return the segment register name for ``seg << 4`` or ``seg * 16``.

    If the segment term is a temporary name (for example ``vvar_*``), resolve
    its defining expression and retry. This keeps SS/DS/ES lowering sound while
    still avoiding speculative text-driven matching.
    """
    return _segment_base_name_8616_impl(node, project, codegen, set())


@cython.ccall
def _segment_base_name_from_dirty_8616(
    dirty: StructuredAstValue,
    project: AngrProjectValue,
    codegen: object,
    seen: object,
) -> object:
    """Resolve a segment name from an angr dirty-temp leaf."""
    dirty_name: object
    reg_name: object
    rhs: object
    varid: object
    reg = _dirty_reg_offset_8616(dirty)
    if isinstance(reg, int):
        reg_name = getattr(project.arch, "register_names", {}).get(reg)
        if isinstance(reg_name, str) and reg_name in _SEGMENT_REGISTER_NAMES_8616:
            return reg_name
    dirty_name = getattr(dirty, "name", None)
    varid = getattr(dirty, "varid", None)
    if isinstance(varid, int):
        dirty_name = f"vvar_{varid}"
    if isinstance(dirty_name, str) and dirty_name.startswith(("vvar_", "tmp_", "ir_")) and codegen is not None:
        rhs = _single_assignment_rhs_for_virtual_name_8616(codegen, dirty_name)
        if rhs is not None:
            return _segment_base_name_8616_impl(rhs, project, codegen, seen)
    return None


@cython.ccall
def _segment_base_name_from_leaf_8616(
    node: StructuredAstValue,
    project: AngrProjectValue,
    codegen: object,
    seen: object,
) -> object:
    """Resolve a segment name from a non-binary-op leaf node."""
    dirty: object
    dirty_name: object
    reg_name: object
    rhs: object
    dirty = getattr(node, "dirty", None)
    if dirty is not None:
        dirty_name = _segment_base_name_from_dirty_8616(dirty, project, codegen, seen)
        if dirty_name is not None:
            return dirty_name
    if isinstance(node, structured_c.CVariable):
        variable = node.variable
        runtime_segment_name = runtime_segment_name_for_variable_8616(variable)
        if isinstance(runtime_segment_name, str):
            return runtime_segment_name
        if isinstance(variable, SimRegisterVariable):
            reg_name = getattr(project.arch, "register_names", {}).get(variable.reg)
            if isinstance(reg_name, str) and reg_name in _SEGMENT_REGISTER_NAMES_8616:
                return reg_name

        variable_name = node.name or getattr(variable, "name", None)
        if (
            isinstance(variable_name, str)
            and variable_name.startswith(("vvar_", "tmp_", "ir_"))
            and codegen is not None
        ):
            rhs = _single_assignment_rhs_8616(codegen, node)
            if rhs is not None:
                return _segment_base_name_8616_impl(rhs, project, codegen, seen)
    return None


@cython.ccall
def _segment_base_name_from_scale_pairs_8616(
    node: StructuredAstValue,
    expected_scale: cython.longlong,
    project: AngrProjectValue,
    codegen: StructuredCodegenValue,
    seen: object,
) -> object:
    """Try both operand orders of ``seg << 4`` / ``seg * 16``."""
    segment_name: object
    maybe_scale: object
    maybe_seg: object
    for maybe_seg, maybe_scale in ((node.lhs, node.rhs), (node.rhs, node.lhs)):
        scale_value = _constant_value_8616(maybe_scale)
        if scale_value != expected_scale:
            if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
                log.warning(
                    "[ss-linear-lowering] segment-base scale mismatch op=%r expected=%r got=%r seg=%s scale=%s expr=%s",
                    node.op,
                    expected_scale,
                    scale_value,
                    _debug_c_repr_8616(maybe_seg),
                    _debug_c_repr_8616(maybe_scale),
                    _debug_c_repr_8616(node),
                )
            continue
        maybe_seg = _strip_casts_8616(maybe_seg)
        segment_name = _segment_base_name_8616_impl(maybe_seg, project, codegen, seen)
        if segment_name is not None:
            return segment_name
    return None


@cython.ccall
def _segment_base_name_8616_impl(
    node: StructuredAstValue,
    project: AngrProjectValue,
    codegen: StructuredCodegenValue,
    seen: object,
) -> object:
    expected_scale: object
    node = _strip_casts_8616(node)
    node_id = id(node)
    if node_id in seen:
        return None
    seen.add(node_id)

    if not isinstance(node, structured_c.CBinaryOp):
        return _segment_base_name_from_leaf_8616(node, project, codegen, seen)

    expected_scale = 4 if node.op == "Shl" else 16 if node.op == "Mul" else None
    if expected_scale is None:
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                "[ss-linear-lowering] segment-base non-scale op=%r expr=%s",
                node.op,
                _debug_c_repr_8616(node),
            )
        return None
    return _segment_base_name_from_scale_pairs_8616(node, expected_scale, project, codegen, seen)


@cython.ccall
def _record_dirty_lhs_8616(
    lhs: object,
    rhs: StructuredAstValue,
    name_map: object,
    multi_name: object,
    first_name_map: object,
) -> None:
    """Record a CDirtyExpression lhs through name and vvar keys."""
    dirty_lhs: object
    dirty_name: object
    dirty_varid: object
    dirty_key: object
    dirty_lhs = getattr(lhs, "dirty", None) if lhs is not None else None
    if dirty_lhs is not None and os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
        log.warning(
            "[ss-linear-lowering] assignment-map dirty lhs text=%s varid=%r tmp_idx=%r "
            "reg_offset=%r variable_offset=%r category=%r was_reg=%r was_tmp=%r rhs=%s",
            _debug_c_repr_8616(lhs),
            _safe_debug_attr_8616(dirty_lhs, "varid"),
            _safe_debug_attr_8616(dirty_lhs, "tmp_idx"),
            _safe_debug_attr_8616(dirty_lhs, "reg_offset"),
            _safe_debug_attr_8616(dirty_lhs, "variable_offset"),
            _safe_debug_attr_8616(dirty_lhs, "category"),
            _safe_debug_attr_8616(dirty_lhs, "was_reg"),
            _safe_debug_attr_8616(dirty_lhs, "was_tmp"),
            _debug_c_repr_8616(rhs),
        )
    dirty_name = getattr(dirty_lhs, "name", None)
    dirty_varid = getattr(dirty_lhs, "varid", None)
    dirty_keys: set[str] = set()
    if isinstance(dirty_name, str):
        dirty_keys.add(dirty_name)
    if isinstance(dirty_varid, int):
        dirty_keys.add(f"vvar_{dirty_varid}")
    for dirty_key in dirty_keys:
        _record_assignment_key_8616(name_map, multi_name, first_name_map, dirty_key, rhs)


@cython.ccall
def _build_assignment_maps_8616(codegen: StructuredCodegenValue) -> StructuredAstValue:
    """Precompute assignment maps used by lowering and validation fingerprinting."""
    root: object
    stmt: object
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if root is None:
        return ({}, {}, {}, set(), set(), set(), {}, {})

    var_id_map: dict[cython.longlong, StructuredAstValue] = {}
    name_map: dict[str, StructuredAstValue] = {}
    reg_map: dict[tuple[Any, ...], StructuredAstValue] = {}
    multi_var: set[cython.longlong] = set()
    multi_name: set[str] = set()
    multi_reg: set[tuple[Any, ...]] = set()
    first_name_map: dict[str, StructuredAstValue] = {}
    first_reg_map: dict[tuple[Any, ...], StructuredAstValue] = {}

    for stmt in _iter_c_statement_nodes_8616(root):
        if not isinstance(stmt, structured_c.CAssignment):
            continue
        lhs = stmt.lhs
        rhs = stmt.rhs
        if not isinstance(lhs, structured_c.CVariable):
            _record_dirty_lhs_8616(lhs, rhs, name_map, multi_name, first_name_map)
            continue
        _record_cvar_lhs_8616(
            lhs, rhs, var_id_map, name_map, reg_map,
            multi_var, multi_name, multi_reg, first_name_map, first_reg_map,
        )

    return (var_id_map, name_map, reg_map, multi_var, multi_name, multi_reg, first_name_map, first_reg_map)


@cython.ccall
def _ensure_assignment_maps_8616(codegen: StructuredCodegenValue) -> object:
    """Return cached maps or build and cache them on codegen."""
    cached: object
    cached = getattr(codegen, "_inertia_assignment_maps", None)
    if cached is not None:
        return cast(tuple[Any, ...], cached)
    maps = _build_assignment_maps_8616(codegen)
    codegen._inertia_assignment_maps = maps
    return cast(tuple[Any, ...], maps)


@cython.ccall
def _single_virtual_carrier_offset_observation_8616(expr: StructuredAstValue) -> object:
    const: object
    terms: object
    sign: object
    term: object
    terms = _flatten_signed_terms_8616(expr)
    if terms is None:
        return None
    base_ids: list[tuple[cython.longlong, cython.longlong]] = []
    const_total = 0
    for sign, term in terms:
        base_id = _extract_vvar_id_8616(term)
        if isinstance(base_id, int):
            base_ids.append((sign, base_id))
            continue
        const = _constant_value_8616(term)
        if const is not None:
            const_total += sign * const
            continue
        return None
    if len(base_ids) != 1:
        return None
    sign, base_id = base_ids[0]
    if sign != 1:
        return None
    return base_id, const_total


@cython.ccall
def _ss_virtual_carrier_offset_observations_8616(
    root: StructuredAstValue, project: AngrProjectValue, codegen: StructuredCodegenValue
) -> object:
    const: object
    observation: object
    seg: object
    segment_name: object
    terms: object
    node: object
    sign: object
    term: object
    observations: dict[cython.longlong, set[cython.longlong]] = {}
    for node in _iter_structured_c_nodes_8616(root):
        node = _strip_casts_8616(node)
        if not isinstance(node, structured_c.CUnaryOp) or node.op != "Dereference":
            continue
        terms = _flatten_signed_terms_8616(getattr(node, "operand", None))
        if terms is None:
            continue

        segment_name = None
        const_total = 0
        offset_terms: list[StructuredAstValue] = []
        malformed = False
        for sign, term in terms:
            seg = _segment_base_name_8616(term, project, codegen=codegen)
            if seg is not None:
                if sign != 1 or segment_name is not None:
                    malformed = True
                    break
                segment_name = seg
                continue
            const = _constant_value_8616(term)
            if const is not None:
                const_total += sign * const
                continue
            offset_terms.append(
                term
                if sign == 1
                else structured_c.CBinaryOp(
                    "Sub",
                    structured_c.CConstant(0, SimTypeInt(signed=False), codegen=codegen),
                    term,
                    codegen=codegen,
                )
            )
        if malformed or segment_name != "ss" or len(offset_terms) != 1:
            continue

        observation = _single_virtual_carrier_offset_observation_8616(offset_terms[0])
        if observation is None:
            continue
        base_id, carrier_const = observation
        observations.setdefault(base_id, set()).add(const_total + carrier_const)
    return observations


@cython.ccall
def _infer_vvar_carrier_deltas_from_ss_alias_observations_8616(
    root: StructuredAstValue, project: AngrProjectValue, codegen: StructuredCodegenValue
) -> object:
    constants: object
    varid: object
    known_offsets = _known_bp_stack_offsets_8616(codegen)
    if not known_offsets:
        return {}
    strong_arg_offsets = _bp_stack_arg_offsets_8616(codegen)
    abi_arg_region_offsets = _bp_stack_abi_argument_region_offsets_8616(known_offsets)
    observations = _ss_virtual_carrier_offset_observations_8616(root, project, codegen)
    inferred: dict[cython.longlong, cython.longlong] = {}

    for varid, constants in observations.items():
        delta = _infer_varid_carrier_delta_8616(
            codegen, constants, strong_arg_offsets, abi_arg_region_offsets, known_offsets
        )
        if isinstance(delta, int):
            inferred[varid] = delta
    if inferred:
        codegen._inertia_stack_carrier_delta_inferred_from_alias_count_8616 = int(
            getattr(codegen, "_inertia_stack_carrier_delta_inferred_from_alias_count_8616", 0) or 0
        ) + len(inferred)
    return inferred


@cython.dataclasses.dataclass
class _VvarCarrierDeltaRun8616:
    """Precompute vvar_id → carrier_delta in a single pass."""

    codegen: StructuredAstValue
    project: StructuredAstValue
    sp_reg: StructuredAstValue
    has_ss_facts: cython.bint
    root: StructuredAstValue
    deltas: object = field(default_factory=dict)
    delta_sources: object = field(default_factory=dict)

    @staticmethod
    def _delta_source_priority(source: StackCarrierDeltaSource8616) -> cython.longlong:
        return _STACK_CARRIER_DELTA_SOURCE_PRIORITY_8616[source]

    @cython.ccall
    def _record_delta(self, lhs_id: cython.longlong, delta: cython.longlong, source: StackCarrierDeltaSource8616) -> cython.bint:
        old_delta: object
        old_source: object
        old_delta = self.deltas.get(lhs_id)
        old_source = self.delta_sources.get(lhs_id)
        if old_source is None:
            self.deltas[lhs_id] = delta
            self.delta_sources[lhs_id] = source
            return True
        if operator.eq(old_delta, delta):
            if self._delta_source_priority(source) > self._delta_source_priority(old_source):
                self.delta_sources[lhs_id] = source
            return False
        if self._delta_source_priority(source) <= self._delta_source_priority(old_source):
            return False
        self.deltas[lhs_id] = delta
        self.delta_sources[lhs_id] = source
        self.codegen._inertia_stack_carrier_delta_alias_override_count_8616 = (
            int(getattr(self.codegen, "_inertia_stack_carrier_delta_alias_override_count_8616", 0) or 0) + 1
        )
        return True

    @cython.ccall
    def _seed_ref_operands_8616(
        self, rhs_stripped: structured_c.CBinaryOp
    ) -> tuple[StructuredAstValue, cython.longlong]:
        """Find the Reference operand and constant delta inside an Add/Sub."""
        lhs_const: object
        ref_node: object
        rhs_const: object
        ref_node = None
        const_delta = 0
        if isinstance(_strip_casts_8616(rhs_stripped.lhs), structured_c.CUnaryOp):
            lhs_u = _strip_casts_8616(rhs_stripped.lhs)
            if lhs_u.op == "Reference":
                ref_node = lhs_u.operand
                rhs_const = _constant_value_8616(rhs_stripped.rhs)
                if rhs_const is not None:
                    const_delta = rhs_const if rhs_stripped.op == "Add" else -rhs_const
        if ref_node is None and isinstance(_strip_casts_8616(rhs_stripped.rhs), structured_c.CUnaryOp):
            rhs_u = _strip_casts_8616(rhs_stripped.rhs)
            if rhs_u.op == "Reference" and rhs_stripped.op == "Add":
                ref_node = rhs_u.operand
                lhs_const = _constant_value_8616(rhs_stripped.lhs)
                if lhs_const is not None:
                    const_delta = lhs_const
        return ref_node, const_delta

    @cython.ccall
    def _record_stack_ref_seed_8616(
        self, ref_node: object, const_delta: cython.longlong, lhs_id: StructuredAstValue
    ) -> cython.bint:
        """Record the seed delta when the Reference targets a stack variable."""
        if ref_node is None:
            return False
        operand = _strip_casts_8616(ref_node)
        if not isinstance(operand, structured_c.CVariable):
            return False
        var = operand.variable
        if not isinstance(var, SimStackVariable):
            return False
        offset = var.offset
        if not isinstance(offset, int):
            return False
        self._record_delta(
            lhs_id,
            offset + const_delta,
            StackCarrierDeltaSource8616.STACK_REFERENCE_SEED,
        )
        return True

    @cython.ccall
    def _seed_from_init(self, expr: object, lhs_id: StructuredAstValue) -> StructuredAstValue:
        if expr is None:
            return None
        rhs_stripped = _strip_casts_8616(expr)
        if isinstance(rhs_stripped, structured_c.CUnaryOp) and rhs_stripped.op == "Reference":
            if self._record_stack_ref_seed_8616(rhs_stripped.operand, 0, lhs_id):
                return True
        elif isinstance(rhs_stripped, structured_c.CBinaryOp) and rhs_stripped.op in {"Add", "Sub"}:
            ref_node, const_delta = self._seed_ref_operands_8616(rhs_stripped)
            if self._record_stack_ref_seed_8616(ref_node, const_delta, lhs_id):
                return True
        if isinstance(rhs_stripped, structured_c.CVariable):
            var = rhs_stripped.variable
            if isinstance(var, SimRegisterVariable) and operator.eq(getattr(var, "reg", None), self.sp_reg) and self.has_ss_facts:
                self._record_delta(lhs_id, 0, StackCarrierDeltaSource8616.SP_REGISTER_SEED)
                return True
        return None

    @cython.ccall
    def _seed_pass_8616(self) -> None:
        """Seed carrier deltas from direct stack-reference initializers."""
        stmt: object
        for stmt in _iter_c_statement_nodes_8616(self.root):
            if not isinstance(stmt, structured_c.CAssignment):
                continue
            lhs_id = _extract_vvar_id_8616(stmt.lhs)
            if not isinstance(lhs_id, int):
                continue
            self._seed_from_init(stmt.rhs, lhs_id)

    @cython.ccall
    def _alias_observation_pass_8616(self) -> None:
        """Record deltas proven by SS-alias observations."""
        delta: object
        lhs_id: object
        if self.project is None:
            return
        for lhs_id, delta in _infer_vvar_carrier_deltas_from_ss_alias_observations_8616(
            self.root, self.project, self.codegen
        ).items():
            self._record_delta(lhs_id, delta, StackCarrierDeltaSource8616.ALIAS_OBSERVATION)

    @cython.ccall
    def _propagate_stmt_8616(self, stmt: StructuredAstValue) -> cython.bint:
        """Record a derived delta for one assignment, returning whether it changed."""
        const: object
        terms: object
        sign: object
        term: object
        if not isinstance(stmt, structured_c.CAssignment):
            return False
        lhs_id = _extract_vvar_id_8616(stmt.lhs)
        if not isinstance(lhs_id, int) or lhs_id in self.deltas:
            return False
        base_ids: list[tuple[cython.longlong, cython.longlong]] = []
        const_total = 0
        unknown = False
        terms = _flatten_signed_terms_8616(stmt.rhs)
        if terms is None:
            return False
        for sign, term in terms:
            base_id = _extract_vvar_id_8616(term)
            if isinstance(base_id, int):
                base_ids.append((sign, base_id))
                continue
            const = _constant_value_8616(term)
            if const is not None:
                const_total += sign * const
                continue
            unknown = True
        if unknown or len(base_ids) != 1:
            return False
        sign, base_id = base_ids[0]
        if sign != 1 or base_id not in self.deltas:
            return False
        return self._record_delta(lhs_id, self.deltas[base_id] + const_total, self.delta_sources[base_id])

    @cython.ccall
    def _propagate_pass_8616(self) -> None:
        """Propagate deltas through single-base copy expressions to fixpoint."""
        stmt: object
        changed = True
        while changed:
            changed = False
            for stmt in _iter_c_statement_nodes_8616(self.root):
                if self._propagate_stmt_8616(stmt):
                    changed = True

    @cython.ccall
    def _report_8616(self) -> None:
        """Publish delta sources and emit the optional debug summary."""
        self.codegen._inertia_stack_carrier_delta_sources_8616 = dict(self.delta_sources)
        if os.environ.get("INERTIA_DEBUG_STACK_CARRIER_DELTAS"):
            log.warning(
                "[stack-carrier-deltas] function=%r deltas=%r sources=%r",
                getattr(getattr(self.codegen, "cfunc", None), "addr", None),
                self.deltas,
                self.delta_sources,
            )

    @cython.ccall
    def run_8616(self) -> object:
        """Run seed, alias-observation, and propagation passes."""
        self._seed_pass_8616()
        self._alias_observation_pass_8616()
        self._propagate_pass_8616()
        self._report_8616()
        return self.deltas


def _build_vvar_carrier_delta_map_8616(codegen: StructuredAstValue) -> object:
    """Precompute vvar_id → carrier_delta in a single pass, caching on codegen."""
    _sp_size: object
    project: object
    root: object
    sp_reg: object
    project = getattr(codegen, "project", None)
    sp_reg, _sp_size = getattr(getattr(project, "arch", None), "registers", {}).get("sp", (None, None))
    has_ss_facts = any(fact.segment_space == "ss" for fact in builtins.iter(_typed_stack_probe_return_facts_8616(codegen)))
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if root is None:
        return {}
    return _VvarCarrierDeltaRun8616(
        codegen=codegen,
        project=project,
        sp_reg=sp_reg,
        has_ss_facts=has_ss_facts,
        root=root,
    ).run_8616()


@cython.ccall
def _ensure_vvar_carrier_delta_map_8616(codegen: StructuredCodegenValue) -> object:
    """Return carrier deltas cached for the current structured-C root."""
    cached: object
    cached_root: object
    root: object
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    cached = getattr(codegen, "_inertia_vvar_carrier_deltas", None)
    cached_root = getattr(codegen, "_inertia_vvar_carrier_delta_root_8616", None)
    if cached is not None and cached_root is root:
        return cast(dict[int, int], cached)
    deltas = _build_vvar_carrier_delta_map_8616(codegen)
    codegen._inertia_vvar_carrier_deltas = deltas
    codegen._inertia_vvar_carrier_delta_root_8616 = root
    return deltas


# ── O(1) lookup wrappers ──


def _single_assignment_rhs_8616(codegen: StructuredCodegenValue, target: StructuredAstValue) -> StructuredAstValue:
    def _impl() -> StructuredAstValue:
        var: object
        var_id: object
        if not isinstance(target, structured_c.CVariable):
            return None
        var_id_map, name_map, reg_map, multi_var, multi_name, multi_reg, _first_name_map, _first_reg_map = (
            _ensure_assignment_maps_8616(codegen)
        )
        var = target.variable
        var_id = id(var) if var is not None else None
        if var_id is not None and var_id in var_id_map and var_id not in multi_var:
            return var_id_map[var_id]
        name = target.name or getattr(var, "name", None)
        if isinstance(name, str) and name in name_map and name not in multi_name:
            return name_map[name]
        if isinstance(var, SimRegisterVariable):
            reg = var.reg
            size = var.size
            if isinstance(reg, int) and isinstance(size, int):
                reg_key = (reg, size)
                if reg_key in reg_map and reg_key not in multi_reg:
                    return reg_map[reg_key]
        return None

    return _impl()


@cython.ccall
def _carrier_reg_and_early_offset_8616(
    node: StructuredAstValue,
    codegen: StructuredAstValue,
    project: StructuredAstValue,
    seen: object,
) -> tuple[StructuredAstValue, StructuredAstValue, tuple[cython.bint, int | None]]:
    """Identify the carrier register/size; resolve vvar indirections eagerly.

    The third element is (handled, offset): when handled is True the caller
    must return offset (which may legitimately be None) immediately.
    """
    bits: object
    delta: object
    dirty: object
    resolved: object
    varid: object
    variable = getattr(node, "variable", None) if isinstance(node, structured_c.CVariable) else None
    dirty = getattr(node, "dirty", None)
    if isinstance(variable, SimRegisterVariable):
        return variable.reg, variable.size, (False, None)
    reg = _dirty_reg_offset_8616(dirty)
    bits = getattr(dirty, "bits", None)
    size = (bits // 8) if isinstance(bits, int) else None
    varid = getattr(dirty, "varid", None)
    if isinstance(reg, int) or not isinstance(varid, int):
        return reg, size, (False, None)
    resolved = _single_assignment_rhs_for_virtual_name_8616(codegen, f"vvar_{varid}")
    if resolved is not None:
        return reg, size, (True, _stack_offset_from_expr_8616(resolved, project, codegen, seen))
    delta = _stack_probe_carrier_delta_8616(node, codegen)
    if delta is not None:
        return reg, size, (True, delta)
    return reg, size, (False, None)


@cython.ccall
def _sp_carrier_offset_8616(
    codegen: StructuredAstValue,
    project: StructuredAstValue,
    reg: StructuredAstValue,
    size: object,
) -> int | None:
    """Accept an SP carrier only under proven SS-fact evidence."""
    sp_reg: object
    sp_size: object
    fact: object
    sp_reg, sp_size = getattr(getattr(project, "arch", None), "registers", {}).get("sp", (None, None))
    if not (isinstance(sp_reg, int) and operator.eq(reg, sp_reg) and (size is None or operator.eq(size, sp_size))):
        return None
    if getattr(codegen, "_inertia_allow_runtime_helper_sp_segment_proof_8616", False):
        codegen._inertia_runtime_helper_sp_segment_proof_count_8616 = (
            int(getattr(codegen, "_inertia_runtime_helper_sp_segment_proof_count_8616", 0) or 0) + 1
        )
        return 0
    if getattr(codegen, "_inertia_allow_direct_sp_for_callee_save_spill", False):
        return 0
    facts = _typed_stack_probe_return_facts_8616(codegen)
    if not facts:
        return None
    for fact in facts:
        if fact.segment_space != "ss":
            continue
        if fact.width > 0:
            return 0
    return None


@cython.ccall
def _stack_pointer_carrier_offset_8616(
    node: StructuredAstValue,
    project: StructuredAstValue,
    codegen: StructuredAstValue,
    seen: object = None,
) -> int | None:
    """Recover the BP-relative offset represented by a stack-pointer carrier."""
    bp_reg: object
    bp_size: object
    size: object
    if seen is None:
        seen = set()
    reg, size, early = _carrier_reg_and_early_offset_8616(node, codegen, project, seen)
    if early[0]:
        return early[1]

    bp_reg, bp_size = getattr(getattr(project, "arch", None), "registers", {}).get("bp", (None, None))
    if isinstance(bp_reg, int) and operator.eq(reg, bp_reg) and (size is None or operator.eq(size, bp_size)):
        return 0
    return _sp_carrier_offset_8616(codegen, project, reg, size)


@cython.ccall
def _lhs_name_8616(lhs: StructuredAstValue) -> object:
    """Extract variable name from CVariable or CDirtyExpression LHS."""
    dirty: object
    name: object
    varid: object
    if isinstance(lhs, structured_c.CVariable):
        return lhs.name or getattr(lhs.variable, "name", None)
    dirty = getattr(lhs, "dirty", None)
    if dirty is not None:
        name = getattr(dirty, "name", None)
        if isinstance(name, str):
            return name
        varid = getattr(dirty, "varid", None)
        if isinstance(varid, int):
            return f"vvar_{varid}"
    return None


@cython.ccall
def _single_assignment_rhs_for_virtual_name_8616(
    codegen: StructuredCodegenValue, target_name: object, *, allow_multi: cython.bint = False
) -> StructuredAstValue:
    (
        _unused_var_id_map,
        name_map,
        _unused_reg_map,
        _unused_multi_var,
        multi_name,
        _unused_multi_reg,
        first_name_map,
        _first_reg_map,
    ) = _ensure_assignment_maps_8616(codegen)
    if allow_multi:
        # O(1) lookup from precomputed first-assignment map
        return first_name_map.get(target_name)
    if target_name in name_map and target_name not in multi_name:
        return name_map[target_name]
    return None


@cython.ccall
def _virtual_carrier_name_8616(node: StructuredAstValue) -> object:
    dirty: object
    dirty_name: object
    varid: object
    dirty = getattr(node, "dirty", None)
    if dirty is not None:
        varid = getattr(dirty, "varid", None)
        if isinstance(varid, int):
            return f"vvar_{varid}"
        dirty_name = getattr(dirty, "name", None)
        if isinstance(dirty_name, str) and dirty_name.startswith(("vvar_", "tmp_", "ir_")):
            return dirty_name
    if isinstance(node, structured_c.CVariable):
        variable = node.variable
        name = node.name or getattr(variable, "name", None)
        if isinstance(name, str) and name.startswith(("vvar_", "tmp_", "ir_")):
            return name
    return None


@cython.ccall
def _rhs_terms_contain_segment_scale_8616(
    terms: object, project: AngrProjectValue, codegen: StructuredCodegenValue
) -> cython.bint:
    sign: object
    term: object
    for sign, term in terms:
        if sign != 1:
            continue
        if _segment_base_name_8616(term, project, codegen=codegen) is not None:
            return True
        if _is_unresolved_segment_scale_candidate_8616(term):
            return True
    return False


@cython.ccall
def _expand_virtual_linear_address_carrier_terms_8616(
    terms: object,
    project: AngrProjectValue,
    codegen: StructuredCodegenValue,
) -> tuple[tuple[cython.longlong, StructuredAstValue], ...]:
    carrier_name: object
    rhs: object
    rhs_terms: object
    rhs_sign: object
    rhs_term: object
    sign: object
    term: object
    expanded: list[tuple[cython.longlong, StructuredAstValue]] = []
    changed = False
    for sign, term in terms:
        carrier_name = _virtual_carrier_name_8616(_strip_casts_8616(term))
        if carrier_name is None:
            expanded.append((sign, term))
            continue
        rhs = _single_assignment_rhs_for_virtual_name_8616(codegen, carrier_name)
        if rhs is None:
            expanded.append((sign, term))
            continue
        rhs_terms = _flatten_signed_terms_8616(rhs)
        if rhs_terms is None or not _rhs_terms_contain_segment_scale_8616(rhs_terms, project, codegen):
            expanded.append((sign, term))
            continue
        changed = True
        for rhs_sign, rhs_term in rhs_terms:
            expanded.append((sign * rhs_sign, rhs_term))
    if changed:
        codegen._inertia_ss_linear_virtual_address_carrier_expanded_8616 = (
            int(getattr(codegen, "_inertia_ss_linear_virtual_address_carrier_expanded_8616", 0) or 0) + 1
        )
    return tuple(expanded)


@cython.ccall
def _extract_vvar_id_8616(node: StructuredAstValue) -> int | None:
    dirty: object
    varid: object
    candidate: object
    dirty = getattr(node, "dirty", None)
    varid = getattr(dirty, "varid", None)
    if isinstance(varid, int):
        return varid
    if isinstance(node, structured_c.CVariable):
        for candidate in (node.name, getattr(node.variable, "name", None)):
            if not (isinstance(candidate, str) and candidate.startswith("vvar_")):
                continue
            try:
                return int(candidate.removeprefix("vvar_"), 10)
            except ValueError:
                return None
    return None


@cython.ccall
def _stack_probe_carrier_delta_8616(node: StructuredAstValue, codegen: StructuredCodegenValue) -> int | None:
    carrier: object
    carrier = _stack_probe_carrier_delta_with_source_8616(node, codegen)
    return carrier[0] if carrier is not None else None


@cython.ccall
def _stack_probe_carrier_delta_with_source_8616(
    node: StructuredAstValue, codegen: StructuredCodegenValue
) -> object:
    delta: object
    sources: object
    varid = _extract_vvar_id_8616(node)
    if not isinstance(varid, int):
        return None
    deltas = _ensure_vvar_carrier_delta_map_8616(codegen)
    delta = deltas.get(varid)
    if not isinstance(delta, int):
        return None
    sources = getattr(codegen, "_inertia_stack_carrier_delta_sources_8616", None)
    source = sources.get(varid) if isinstance(sources, dict) else None
    source = source if isinstance(source, StackCarrierDeltaSource8616) else None
    return delta, source


@cython.ccall
def _vvar_carrier_delta_from_name_8616(
    node_name: object,
    codegen: StructuredCodegenValue,
) -> object:
    delta: object
    sources: object
    if not node_name.startswith("vvar_"):
        return None
    suffix = node_name.removeprefix("vvar_")
    if not suffix.isdigit():
        return None
    varid = int(suffix)
    deltas = _ensure_vvar_carrier_delta_map_8616(codegen)
    delta = deltas.get(varid)
    if not isinstance(delta, int):
        return None
    sources = getattr(codegen, "_inertia_stack_carrier_delta_sources_8616", None)
    source = sources.get(varid) if isinstance(sources, dict) else None
    source = source if isinstance(source, StackCarrierDeltaSource8616) else None
    return delta, source


@cython.ccall
def _resolve_virtual_name_offset_8616(
    node_name: object, project: AngrProjectValue, codegen: StructuredCodegenValue, seen: object
) -> int | None:
    carrier_delta: object
    resolved: object
    rhs: object
    if not (node_name.startswith(("vvar_", "tmp_", "ir_"))):
        return None
    carrier_delta = _vvar_carrier_delta_from_name_8616(node_name, codegen)
    if carrier_delta is not None and carrier_delta[1] is StackCarrierDeltaSource8616.ALIAS_OBSERVATION:
        return carrier_delta[0]
    rhs = _single_assignment_rhs_for_virtual_name_8616(codegen, node_name)
    if rhs is None:
        return None
    resolved = _stack_offset_from_expr_8616(rhs, project, codegen, seen)
    if resolved is not None:
        return resolved
    return carrier_delta[0] if carrier_delta is not None else None


@cython.ccall
def _resolve_stack_offset_from_variable_8616(
    node: StructuredAstValue, project: AngrProjectValue, codegen: StructuredCodegenValue, seen: object
) -> int | None:
    carrier_offset: object
    resolved: object
    rhs: object
    variable: object
    variable = getattr(node, "variable", None)
    if isinstance(variable, SimStackVariable):
        stack_offset = machine_bp_offset_for_stack_variable_8616(codegen, variable)
        return stack_offset if isinstance(stack_offset, int) else None
    if isinstance(variable, SimRegisterVariable):
        carrier_offset = _stack_pointer_carrier_offset_8616(node, project, codegen, seen)
        if carrier_offset is not None:
            return carrier_offset
    rhs = _single_assignment_rhs_8616(codegen, node)
    if rhs is not None:
        return _stack_offset_from_expr_8616(rhs, project, codegen, seen)
    node_name = getattr(node, "name", None) or getattr(variable, "name", None)
    if isinstance(node_name, str):
        resolved = _resolve_virtual_name_offset_8616(node_name, project, codegen, seen)
        if resolved is not None:
            return resolved
        if node_name.startswith("vvar_"):
            return _stack_probe_carrier_delta_8616(node, codegen)
    return None


@cython.ccall
def _dirty_varid_offset_8616(
    varid: cython.longlong,
    node: StructuredAstValue,
    project: AngrProjectValue,
    codegen: StructuredCodegenValue,
    seen: object,
    diag: object,
) -> int | None:
    carrier: object
    resolved: object
    rhs: object
    diag["varid"] = varid
    carrier = _stack_probe_carrier_delta_with_source_8616(node, codegen)
    if carrier is not None and carrier[1] is StackCarrierDeltaSource8616.ALIAS_OBSERVATION:
        return carrier[0]
    target_name = f"vvar_{varid}"
    rhs = _single_assignment_rhs_for_virtual_name_8616(codegen, target_name, allow_multi=True)
    if rhs is not None:
        resolved = _stack_offset_from_expr_8616(rhs, project, codegen, seen)
        if resolved is not None:
            return resolved
        diag["rhs_found_but_unresolvable"] = True
    else:
        diag["rhs_not_found"] = True
    if carrier is not None:
        return carrier[0]
    diag["carrier_delta_none"] = True
    return None


@cython.ccall
def _dirty_name_offset_8616(
    dirty_name: object,
    project: AngrProjectValue,
    codegen: StructuredCodegenValue,
    seen: object,
    diag: object,
) -> int | None:
    resolved: object
    rhs: object
    diag["dirty_name"] = dirty_name
    resolved = _resolve_virtual_name_offset_8616(dirty_name, project, codegen, seen)
    if resolved is not None:
        return resolved
    if dirty_name.startswith(("vvar_", "tmp_", "ir_")):
        rhs = _single_assignment_rhs_for_virtual_name_8616(codegen, dirty_name)
        if rhs is None:
            diag["rhs_not_found"] = True
        else:
            diag["rhs_found_but_unresolvable"] = True
    return None


@cython.ccall
def _resolve_stack_offset_from_dirty_8616(
    node: StructuredAstValue, project: AngrProjectValue, codegen: StructuredCodegenValue, seen: object
) -> int | None:
    _bp_size: object
    bp_reg: object
    carrier_offset: object
    dirty: object
    dirty_name: object
    resolved: object
    varid: object
    dirty = getattr(node, "dirty", None)
    if dirty is None:
        return None
    varid = getattr(dirty, "varid", None)
    dirty_name = getattr(dirty, "name", None)
    diag: dict[str, StructuredAstValue] = {}
    dirty_reg = _dirty_reg_offset_8616(dirty)
    bp_reg, _bp_size = getattr(getattr(project, "arch", None), "registers", {}).get("bp", (None, None))
    if isinstance(dirty_reg, int) and isinstance(bp_reg, int) and operator.eq(dirty_reg, bp_reg):
        return 0
    if isinstance(varid, int):
        resolved = _dirty_varid_offset_8616(varid, node, project, codegen, seen, diag)
        if resolved is not None:
            return resolved
    elif isinstance(dirty_name, str):
        resolved = _dirty_name_offset_8616(dirty_name, project, codegen, seen, diag)
        if resolved is not None:
            return resolved
    else:
        diag["no_varid_or_name"] = True
    carrier_offset = _stack_pointer_carrier_offset_8616(node, project, codegen, seen)
    if carrier_offset is not None:
        return carrier_offset
    diag["carrier_none"] = True
    _log_refusal_8616(codegen, "cdirty_diag", **diag)
    return None


@cython.ccall
def _resolve_binary_stack_base_shortcuts_8616(node: StructuredAstValue, codegen: StructuredCodegenValue) -> int | None:
    base: object
    lhs_const: object
    rhs_const: object
    if _is_stack_base_placeholder_8616(node.lhs):
        rhs_const = _constant_value_8616(node.rhs)
        if rhs_const is not None:
            base = _stack_base_bp_bias_8616(node.lhs, codegen)
            if base is not None:
                return base + (int(rhs_const) if node.op == "Add" else -int(rhs_const))
    if node.op == "Add" and _is_stack_base_placeholder_8616(node.rhs):
        lhs_const = _constant_value_8616(node.lhs)
        if lhs_const is not None:
            base = _stack_base_bp_bias_8616(node.rhs, codegen)
            if base is not None:
                return base + int(lhs_const)
    return None


@cython.ccall
def _is_unresolved_segment_scale_candidate_8616(node: StructuredAstValue) -> cython.bint:
    maybe_scale: object
    maybe_segment: object
    node = _strip_casts_8616(node)
    if not isinstance(node, structured_c.CBinaryOp):
        return False
    if node.op == "Mul":
        pairs: tuple[tuple[Any, Any], ...] = ((node.lhs, node.rhs), (node.rhs, node.lhs))
        expected_scale = 16
    elif node.op == "Shl":
        pairs = ((node.lhs, node.rhs),)
        expected_scale = 4
    else:
        return False
    for maybe_segment, maybe_scale in pairs:
        if operator.eq(_constant_value_8616(maybe_scale), expected_scale) and _constant_value_8616(maybe_segment) is None:
            return True
    return False


@cython.ccall
def _is_stack_offset_term_direct_8616(node: StructuredAstValue) -> cython.bint:
    variable: object
    node = _strip_casts_8616(node)
    if isinstance(node, structured_c.CUnaryOp) and node.op == "Reference":
        variable = getattr(node.operand, "variable", None)
        return isinstance(variable, SimStackVariable)

    variable = getattr(node, "variable", None)
    if isinstance(variable, SimStackVariable):
        return True

    if isinstance(node, structured_c.CBinaryOp) and node.op in {"Add", "Sub"}:
        lhs = node.lhs
        rhs = node.rhs
        lhs_is_const = _constant_value_8616(lhs) is not None
        rhs_is_const = _constant_value_8616(rhs) is not None
        if lhs_is_const and _is_stack_offset_term_direct_8616(rhs):
            return True
        if rhs_is_const and _is_stack_offset_term_direct_8616(lhs):
            return True

    return _constant_value_8616(node) is not None


@cython.ccall
def _stack_offset_term_stackish_8616(
    node: StructuredAstValue, project: AngrProjectValue, codegen: StructuredCodegenValue
) -> cython.bint:
    if _is_stack_offset_term_direct_8616(node):
        return True
    return _stack_offset_from_expr_8616(node, project, codegen) is not None


def _ss_probe_enabled_8616(codegen: StructuredAstValue) -> cython.bint:
    return any(fact.segment_space == "ss" for fact in builtins.iter(_typed_stack_probe_return_facts_8616(codegen)))


@cython.ccall
def _slot_range_contains_access_8616(
    slot_offset: StructuredAstValue,
    slot_width: StructuredAstValue,
    displacement: cython.longlong,
    width: int | None,
) -> cython.bint:
    """Check whether a proven stack slot fully contains the access range."""
    return (
        isinstance(width, int)
        and width > 0
        and isinstance(slot_width, int)
        and slot_width > 0
        and slot_offset < displacement
        and displacement + width <= slot_offset + slot_width
    )


def _has_stack_storage_evidence_for_displacement_8616(
    codegen: StructuredAstValue, displacement: cython.longlong, width: int | None
) -> cython.bint:
    facts: object
    fact: object
    displacement = _canonical_stack_offset_8616(displacement)
    if alias_proves_stack_range_8616(codegen, displacement, width):
        return True
    if isinstance(width, int) and width > 0 and any(
        binding.is_stable and binding.contains_access(displacement, width)
        for binding in builtins.iter(_stack_bindings_from_codegen_8616(codegen))
    ):
        return True
    facts = getattr(codegen, "_inertia_semantic_alias_facts", None)
    if not isinstance(facts, list):
        return False
    for fact in facts:
        if not isinstance(fact, AliasStorageFacts):
            continue
        identity = fact.identity
        if not (isinstance(identity, tuple) and len(identity) >= 2 and identity[0] == "stack"):
            continue
        slot = identity[1]
        if not isinstance(slot, _StackSlotIdentity):
            continue
        slot_offset = _canonical_stack_offset_8616(slot.offset)
        slot_width = slot.width
        if slot_offset == displacement and (
            not isinstance(width, int) or width <= 0 or not isinstance(slot_width, int) or slot_width >= width
        ):
            return True
        if _slot_range_contains_access_8616(slot_offset, slot_width, displacement, width):
            return True
    return False


@cython.ccall
def _resolve_binary_stack_probe_fallback_8616(
    node: StructuredAstValue, lhs: object, rhs: object, codegen: StructuredCodegenValue
) -> int | None:
    if lhs is None:
        rhs_const = _constant_value_8616(node.rhs)
        lhs_delta = _stack_probe_carrier_delta_8616(_strip_casts_8616(node.lhs), codegen)
        if isinstance(rhs_const, int) and isinstance(lhs_delta, int):
            return lhs_delta + (rhs_const if node.op == "Add" else -rhs_const)
    if rhs is None and node.op == "Add":
        lhs_const = _constant_value_8616(node.lhs)
        rhs_delta = _stack_probe_carrier_delta_8616(_strip_casts_8616(node.rhs), codegen)
        if isinstance(lhs_const, int) and isinstance(rhs_delta, int):
            return lhs_const + rhs_delta
    return None


def _resolve_stack_offset_from_binary_8616(
    node: StructuredAstValue, project: AngrProjectValue, codegen: StructuredCodegenValue, seen: object
) -> int | None:
    def _impl() -> StructuredAstValue:
        fallback: object
        lhs: object
        rhs: object
        shortcut: object
        shortcut = _resolve_binary_stack_base_shortcuts_8616(node, codegen)
        if shortcut is not None:
            return shortcut
        lhs = _stack_offset_from_expr_8616(node.lhs, project, codegen, seen)
        rhs = _stack_offset_from_expr_8616(node.rhs, project, codegen, seen)
        fallback = _resolve_binary_stack_probe_fallback_8616(node, lhs, rhs, codegen)
        if fallback is not None:
            return fallback
        if lhs is None and _constant_value_8616(node.rhs) is not None:
            return None
        if rhs is None and _constant_value_8616(node.lhs) is not None and node.op == "Add":
            return None
        if lhs is None or rhs is None:
            return None
        return lhs + rhs if node.op == "Add" else lhs - rhs

    return cast(int | None, _impl())


@cython.ccall
def _stack_offset_cache_entry_8616(
    codegen: StructuredCodegenValue,
    node_id: cython.longlong,
    seen: object,
    offset_cache: object,
) -> tuple[cython.bint, int | None]:
    """Return (True, cached) on a cache/seen hit, else record the visit and continue."""
    cached: object
    if node_id in offset_cache:
        cached = offset_cache.get(node_id)
        if cached is _UNRESOLVED_STACK_OFFSET_8616:
            return True, None
        return True, cached
    if node_id in seen or len(seen) > 8192:
        offset_cache[node_id] = _UNRESOLVED_STACK_OFFSET_8616
        return True, None
    seen.add(node_id)
    return False, None


@cython.ccall
def _stack_offset_cache_record_8616(
    offset_cache: object, node_id: cython.longlong, resolved: object
) -> int | None:
    """Cache a resolution result, marking unresolvable nodes explicitly."""
    offset_cache[node_id] = resolved if resolved is not None else _UNRESOLVED_STACK_OFFSET_8616
    return resolved


@cython.ccall
def _stack_offset_leaf_value_8616(
    codegen: StructuredCodegenValue, node: StructuredAstValue
) -> int | None:
    """Resolve trivial leaf offsets: native anchor, constant, BP/stack_base bases."""
    const: object
    native_anchor: object
    runtime_gp_view: object
    native_anchor = machine_bp_offset_for_native_anchor_8616(codegen, node)
    if native_anchor is not None:
        return native_anchor
    const = _constant_value_8616(node)
    if const is not None:
        return const
    runtime_gp_view = runtime_gp_expression_view_8616(node)
    if runtime_gp_view is not None and runtime_gp_view.register_name == "bp":
        return 0
    return _stack_base_bp_bias_8616(node, codegen)


@cython.ccall
def _stack_offset_reference_value_8616(
    codegen: StructuredCodegenValue,
    node: StructuredAstValue,
    offset_cache: object,
    node_id: cython.longlong,
) -> tuple[cython.bint, int | None]:
    """Handle the ``Reference`` arm; returns (handled, offset)."""
    if not (isinstance(node, structured_c.CUnaryOp) and node.op == "Reference"):
        return False, None
    operand = _strip_casts_8616(node.operand)
    variable = getattr(operand, "variable", None) if isinstance(operand, structured_c.CVariable) else None
    if isinstance(variable, SimStackVariable):
        variable_offset = machine_bp_offset_for_stack_variable_8616(codegen, variable)
        if isinstance(variable_offset, int):
            offset_cache[node_id] = variable_offset
            return True, variable_offset
    offset_cache[node_id] = _UNRESOLVED_STACK_OFFSET_8616
    return True, None


@cython.ccall
def _stack_offset_nonleaf_value_8616(
    node: StructuredAstValue,
    project: AngrProjectValue,
    codegen: StructuredCodegenValue,
    seen: object,
) -> int | None:
    """Resolve an offset from variable/dirty/binary nodes; None when unsupported."""
    resolved: object
    if isinstance(node, structured_c.CVariable):
        return _resolve_stack_offset_from_variable_8616(node, project, codegen, seen)
    resolved = _resolve_stack_offset_from_dirty_8616(node, project, codegen, seen)
    if resolved is not None:
        return resolved
    resolved = _stack_pointer_carrier_offset_8616(node, project, codegen, seen)
    if resolved is not None:
        return resolved
    if isinstance(node, structured_c.CBinaryOp) and node.op in {"Add", "Sub"}:
        return _resolve_stack_offset_from_binary_8616(node, project, codegen, seen)
    return None


@cython.ccall
def _stack_offset_from_expr_8616(
    node: StructuredAstValue, project: AngrProjectValue, codegen: StructuredCodegenValue, seen: object = None
) -> int | None:
    """Resolve stack-address expressions using their proven coordinate domain."""
    leaf: object
    offset_cache: object
    if seen is None:
        seen = set()
    node = _strip_casts_8616(node)
    offset_cache = getattr(codegen, "_inertia_stack_offset_cache", None)
    if not isinstance(offset_cache, dict):
        offset_cache = {}
        codegen._inertia_stack_offset_cache = offset_cache
    node_id = id(node)
    hit, cached = _stack_offset_cache_entry_8616(codegen, node_id, seen, offset_cache)
    if hit:
        return cached

    leaf = _stack_offset_leaf_value_8616(codegen, node)
    if leaf is not None:
        offset_cache[node_id] = leaf
        return leaf

    handled, ref_value = _stack_offset_reference_value_8616(codegen, node, offset_cache, node_id)
    if handled:
        return ref_value

    resolved = _stack_offset_nonleaf_value_8616(node, project, codegen, seen)
    return _stack_offset_cache_record_8616(offset_cache, node_id, resolved)


def _log_refusal_8616(codegen: StructuredCodegenValue, kind: object, /, **details: StructuredAstValue) -> None:
    refusals: object
    refusals = getattr(codegen, "_inertia_ss_lowering_refusal_log", None)
    normalized = {k: str(v) for k, v in builtins.iter(details.items())}
    if isinstance(refusals, list):
        refusals.append({"kind": kind, **normalized})
    if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
        log.warning("[ss-linear-lowering] refusal kind=%s details=%r", kind, normalized)


def _debug_c_repr_8616(node: StructuredAstValue) -> object:
    try:
        chunks = node.c_repr_chunks(asexpr=True)
        return "".join(str(text) for text, _obj in iter(chunks))
    except Exception:
        return repr(node)


@cython.ccall
def _safe_debug_attr_8616(obj: StructuredAstValue, attr: object) -> StructuredAstValue:
    try:
        return getattr(obj, attr, None)
    except (AttributeError, TypeError, ValueError):
        return None
