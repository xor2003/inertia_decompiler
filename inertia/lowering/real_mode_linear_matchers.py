# cython: language_level=3, infer_types=True
"""Matchers for stable linear stack and DS/ES global accesses with the callee-saved spill prune.

Layer: Types/Lowering.
Responsibility: match proven SS-linear stack accesses and DS/ES linear global addresses and
dereferences, and prune or materialize callee-saved, control-stack-escape and frame
prologue carriers.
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
from dataclasses import field
from typing import cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimTypeChar, SimTypeInt, SimTypePointer
from angr.sim_variable import (
    SimMemoryVariable,
    SimRegisterVariable,
    SimStackVariable,
    SimTemporaryVariable,
    SimVariable,
)
from capstone.x86_const import X86_GRP_RET, X86_INS_MOV, X86_INS_POP, X86_INS_PUSH, X86_INS_RET, X86_REG_BP, X86_REG_SP

from inertia.alias.alias_model import _stack_storage_facts_for_segmented_address_8616
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.lowering.structured_tags import copy_structured_tags_8616

from .callee_saved_frame import (
    CalleeSavedFrameCarrierKind8616,
    CalleeSavedFrameInstructionRole8616,
    CalleeSavedFramePair8616,
    CalleeSavedFramePairSemantics8616,
    CalleeSavedFramePruneFact8616,
    CalleeSavedFramePruneRecord8616,
    callee_saved_frame_pairs_8616,
)
from .control_stack_escape import classify_control_stack_escape_8616, materialize_control_stack_escape_8616
from .gp_register_state import (
    runtime_gp_live_in_name_8616,
    runtime_gp_name_for_variable_8616,
    runtime_gp_state_names_8616,
)
from .linear_global_decomposition_cache import LinearGlobalDecompositionCache8616
from .physical_registers import physical_register_name_8616
from .real_mode_linear_contracts import (
    AngrProjectValue,
    RealModeLinearGlobalAddress8616,
    RealModeLinearStackAccess8616,
    StructuredAstValue,
    StructuredCodegenValue,
    _dirty_reg_offset_8616,
    _record_real_mode_global_lowering_evidence_8616,
    _replace_children_walk_8616,
    log,
)
from .real_mode_linear_expressions import (
    _address_label_value_8616,
    _constant_value_8616,
    _cvar_has_array_type_8616,
    _dereference_access_width_bytes_8616,
    _flatten_signed_terms_8616,
    _global_displacement_known_8616,
    _global_size_from_displacement_8616,
    _infer_stack_base_bp_bias_8616,
    _known_bp_stack_offsets_8616,
    _linear_carrier_key_8616,
    _normalize_address_label_terms_8616,
    _strip_casts_8616,
    _term_contains_memory_address_label_8616,
    _type_for_access_width_8616,
)
from .real_mode_linear_global_facts import (
    _capstone_insns_for_direct_global_update_8616,
    _direct_global_update_blocks_8616,
)
from .real_mode_linear_stack_offsets import (
    _debug_c_repr_8616,
    _expand_virtual_linear_address_carrier_terms_8616,
    _has_stack_storage_evidence_for_displacement_8616,
    _is_stack_offset_term_direct_8616,
    _is_unresolved_segment_scale_candidate_8616,
    _log_refusal_8616,
    _segment_base_name_8616,
    _single_assignment_rhs_8616,
    _single_assignment_rhs_for_virtual_name_8616,
    _ss_probe_enabled_8616,
    _stack_offset_from_expr_8616,
    _stack_offset_term_stackish_8616,
)
from .segment_access_policy import (
    may_lower_codegen_access_to_entry_ds_object_8616,
    may_lower_codegen_address_to_entry_ds_object_8616,
)
from .stack_address_coordinates import (
    absolute_machine_bp_offset_from_wrapped_anchor_8616,
    machine_bp_offset_for_entry_sp_anchor_8616,
    native_entry_sp_offset_for_anchor_8616,
)
from .stack_lowering_from_facts import _canonical_stack_offset_8616
from .stack_storage_evidence import proven_bp_entry_sp_delta_8616
from .stack_variable_coordinates import machine_bp_offset_for_stack_variable_8616


@cython.dataclasses.dataclass
class _LinearGlobalDecomposer8616:
    """Decompose one signed-term expression into segment + displacement + residuals."""

    project: AngrProjectValue
    codegen: StructuredCodegenValue
    seen_carriers: object
    carrier_cache: LinearGlobalDecompositionCache8616 | None
    segment_name: object = None
    displacement: cython.longlong = 0
    residual_terms: object = field(default_factory=list)

    @cython.ccall
    def _single_assignment_linear_carrier_rhs(self, term: StructuredAstValue) -> StructuredAstValue:
        """Resolve a carrier term to its single assignment RHS."""
        key: object
        rhs: object
        if self.codegen is None:
            return None
        key = _linear_carrier_key_8616(term)
        if key is None or key in self.seen_carriers:
            return None
        self.seen_carriers.add(key)
        term = _strip_casts_8616(term)
        rhs = _single_assignment_rhs_8616(self.codegen, term) if isinstance(term, structured_c.CVariable) else None
        if rhs is None and key[0] == "name" and isinstance(key[1], str):
            rhs = _single_assignment_rhs_for_virtual_name_8616(self.codegen, key[1])
        if rhs is not None:
            self.codegen._inertia_real_mode_global_carrier_resolved_count_8616 = (
                int(getattr(self.codegen, "_inertia_real_mode_global_carrier_resolved_count_8616", 0) or 0) + 1
            )
        return rhs

    @cython.ccall
    def _record_label_constants_8616(self, count: cython.longlong) -> None:
        """Bump the folded address-label constant counter."""
        if count and self.codegen is not None:
            self.codegen._inertia_real_mode_global_address_label_constants = (
                int(getattr(self.codegen, "_inertia_real_mode_global_address_label_constants", 0) or 0) + count
            )

    @cython.ccall
    def _carrier_decomposition_8616(
        self, term: StructuredAstValue, carrier_key: object
    ) -> StructuredAstValue:
        """Decompose a carrier term through its defining assignment, with caching."""
        carrier_rhs: object
        decomposed_carrier: object
        decomposed_carrier = None
        if carrier_key is not None and carrier_key not in self.seen_carriers and self.carrier_cache is not None:
            cached = self.carrier_cache.lookup(carrier_key)
            if cached.found:
                self.seen_carriers.add(carrier_key)
                decomposed_carrier = cached.result
        if decomposed_carrier is None and carrier_key not in self.seen_carriers:
            carrier_rhs = self._single_assignment_linear_carrier_rhs(term)
            if carrier_rhs is not None:
                decomposed_carrier = _decompose_linear_global_terms_8616(
                    carrier_rhs,
                    self.project,
                    codegen=self.codegen,
                    _seen_carriers=self.seen_carriers,
                    _carrier_cache=self.carrier_cache,
                )
            if carrier_key is not None and self.carrier_cache is not None:
                self.carrier_cache.record(carrier_key, decomposed_carrier)
        return decomposed_carrier

    def _absorb_carrier_8616(self, sign: cython.longlong, decomposed_carrier: StructuredAstValue) -> cython.bint:
        """Merge a decomposed carrier into this term list; False on conflict."""
        carrier_segment: object
        carrier_segment, carrier_displacement, carrier_residual_terms = decomposed_carrier
        if carrier_segment is not None:
            if sign != 1 or self.segment_name is not None:
                return False
            self.segment_name = carrier_segment
        self.displacement += sign * carrier_displacement
        self.residual_terms.extend(
            (sign * carrier_sign, carrier_term) for carrier_sign, carrier_term in iter(carrier_residual_terms)
        )
        return True

    @cython.ccall
    def _classify_term_8616(self, sign: cython.longlong, term: StructuredAstValue, allow_sp_anchor: cython.bint) -> cython.bint:
        """Fold one signed term into segment, displacement, or residuals."""
        const: object
        decomposed_carrier: object
        label_value: object
        seg: object
        seg = _segment_base_name_8616(term, self.project, codegen=self.codegen)
        if seg is not None:
            if sign != 1 or self.segment_name is not None:
                return False
            self.segment_name = seg
            return True
        label_value = _address_label_value_8616(term, allow_sp_anchor=allow_sp_anchor)
        if label_value is not None:
            self.displacement += sign * label_value
            self._record_label_constants_8616(1)
            return True
        term, folded_count = _normalize_address_label_terms_8616(
            term,
            codegen=self.codegen,
            allow_sp_anchor=allow_sp_anchor,
        )
        self._record_label_constants_8616(folded_count)
        const = _constant_value_8616(term)
        if const is not None:
            self.displacement += sign * const
            return True
        carrier_key = _linear_carrier_key_8616(term)
        decomposed_carrier = self._carrier_decomposition_8616(term, carrier_key)
        if decomposed_carrier is not None:
            return self._absorb_carrier_8616(sign, decomposed_carrier)
        if not _address_projection_term_is_safe_8616(term):
            return False
        self.residual_terms.append((sign, term))
        return True

    def decompose_8616(self, node: StructuredAstValue) -> object:
        """Run the term classification; None when any term is unsafe."""
        terms: object
        sign: object
        term: object
        terms = _flatten_signed_terms_8616(node)
        if terms is None:
            return None
        allow_sp_anchor = any(_term_contains_memory_address_label_8616(term) for _sign, term in iter(terms))
        for sign, term in terms:
            if not self._classify_term_8616(sign, term, allow_sp_anchor):
                return None
        return self.segment_name, self.displacement, tuple(self.residual_terms)


@cython.ccall
def _decompose_linear_global_terms_8616(
    node: StructuredAstValue,
    project: AngrProjectValue,
    codegen: StructuredCodegenValue = None,
    _seen_carriers: object = None,
    _carrier_cache: LinearGlobalDecompositionCache8616 | None = None,
) -> object:
    """Decompose a signed-term expression into segment, displacement, residuals."""
    return _LinearGlobalDecomposer8616(
        project=project,
        codegen=codegen,
        seen_carriers=_seen_carriers if _seen_carriers is not None else set(),
        carrier_cache=_carrier_cache,
    ).decompose_8616(node)


@cython.dataclasses.dataclass
class _SsLinearMatch8616:
    """Match a dereference of ``(ss << 4) + stack_offset`` with stack proof."""

    node: StructuredAstValue
    project: AngrProjectValue
    codegen: StructuredCodegenValue
    segment_name: object = None
    offset_total: cython.longlong = 0
    offset_terms: object = field(default_factory=list)
    unresolved_segment_terms: object = field(default_factory=list)
    inferred_ss_from_stack_fact: cython.bint = False
    base_offset: int | None = None
    width: StructuredAstValue = None
    displacement: cython.longlong = 0
    known_offsets: StructuredAstValue = ()

    @cython.ccall
    def _classify_terms_8616(self, terms: StructuredAstValue) -> cython.bint:
        """Fold each signed term into segment, const, or offset evidence."""
        const: object
        seg: object
        sign: object
        term: object
        for sign, term in terms:
            seg = _segment_base_name_8616(term, self.project, codegen=self.codegen)
            if seg is not None:
                if sign != 1 or self.segment_name is not None:
                    return False
                self.segment_name = seg
                continue
            const = _constant_value_8616(term)
            if const is not None:
                self.offset_total += sign * const
                continue
            if sign == 1 and _is_unresolved_segment_scale_candidate_8616(term):
                self.unresolved_segment_terms.append(term)
                continue
            self.offset_terms.append(
                term
                if sign == 1
                else structured_c.CBinaryOp(
                    "Sub",
                    structured_c.CConstant(0, SimTypeInt(signed=False), codegen=self.codegen),
                    term,
                    codegen=self.codegen,
                )
            )
        return True

    @cython.ccall
    def _infer_ss_segment_8616(self) -> None:
        """Infer an SS segment when one stack-offset term carries proof."""
        candidate_base_offset: object
        if self.segment_name is None and len(self.unresolved_segment_terms) == 1 and len(self.offset_terms) == 1:
            candidate_base_offset = _stack_offset_from_expr_8616(self.offset_terms[0], self.project, self.codegen)
            if candidate_base_offset is not None:
                candidate_displacement = candidate_base_offset + self.offset_total
                if _has_stack_storage_evidence_for_displacement_8616(self.codegen, candidate_displacement, self.width):
                    self.segment_name = "ss"
                    self.base_offset = candidate_base_offset
                    self.inferred_ss_from_stack_fact = True
                    self.codegen._inertia_ss_segment_inferred_from_stack_offset_count = (
                        int(getattr(self.codegen, "_inertia_ss_segment_inferred_from_stack_offset_count", 0) or 0) + 1
                    )

    def _refused_on_segment_shape_8616(self) -> cython.bint:
        """Refuse when the segment or term shape is not a proven stack access."""
        if not (
            self.segment_name != "ss"
            or (self.unresolved_segment_terms and not self.inferred_ss_from_stack_fact)
            or len(self.offset_terms) > 1
        ):
            return False
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            _log_refusal_8616(
                self.codegen,
                "segment_or_terms",
                segment=self.segment_name,
                terms=len(self.offset_terms),
                unresolved_segments=len(self.unresolved_segment_terms),
                operand=repr(self.node.operand),
                offset_term_types=tuple(type(term).__name__ for term in iter(self.offset_terms)),
                offset_terms=tuple(_debug_c_repr_8616(term) for term in iter(self.offset_terms)),
            )
        else:
            _log_refusal_8616(self.codegen, "segment_or_terms", segment=self.segment_name, terms=len(self.offset_terms))
        return True

    @cython.ccall
    def _resolve_base_offset_8616(self) -> cython.bint:
        """Resolve the base BP offset; False when unresolvable."""
        self.known_offsets = _known_bp_stack_offsets_8616(self.codegen)
        if self.base_offset is None and len(self.offset_terms) == 0:
            self.base_offset = 0
        elif self.base_offset is None:
            self.base_offset = _stack_offset_from_expr_8616(self.offset_terms[0], self.project, self.codegen)
        if self.base_offset is None and len(self.offset_terms) == 1 and self.offset_total in self.known_offsets:
            self.base_offset = 0
        if self.base_offset is None:
            _log_refusal_8616(
                self.codegen,
                "offset_unresolved",
                segment=self.segment_name,
                offset_expr_type=type(self.offset_terms[0]).__name__ if self.offset_terms else "None",
                const_offset=self.offset_total,
            )
            return False
        return True

    @cython.ccall
    def _rebase_absolute_anchor_8616(self) -> None:
        """Rebase onto the wrapped anchor when the computed offset lacks proof."""
        assert self.base_offset is not None
        absolute_displacement = (
            absolute_machine_bp_offset_from_wrapped_anchor_8616(
                self.offset_terms[0],
                self.offset_total,
                self.known_offsets,
            )
            if len(self.offset_terms) == 1
            else None
        )
        if (
            isinstance(absolute_displacement, int)
            and not _has_stack_storage_evidence_for_displacement_8616(
                self.codegen,
                self.base_offset + self.offset_total,
                self.width,
            )
        ):
            self.base_offset = 0
            self.offset_total = absolute_displacement

    def _ss_offset_alias_ok_8616(self) -> cython.bint:
        """Require stack-alias evidence for non-direct SS offset terms."""
        assert self.base_offset is not None
        if self.segment_name != "ss" or all(
            _is_stack_offset_term_direct_8616(term) for term in iter(self.offset_terms)
        ):
            return True
        if _has_stack_storage_evidence_for_displacement_8616(
            self.codegen, self.base_offset + self.offset_total, self.width
        ) or all(
            _stack_offset_term_stackish_8616(term, self.project, self.codegen) for term in iter(self.offset_terms)
        ) or self.base_offset + self.offset_total in self.known_offsets or (
            _ss_probe_enabled_8616(self.codegen)
            and all(
                _stack_offset_term_stackish_8616(term, self.project, self.codegen) for term in iter(self.offset_terms)
            )
        ):
            self.codegen._inertia_ss_segment_inferred_from_stack_offset_count += 1
            return True
        _log_refusal_8616(
            self.codegen,
            "no_stack_alias_fact_for_ss_offset",
            segment=self.segment_name,
            displacement=self.base_offset + self.offset_total,
            width=self.width,
        )
        return False

    @cython.ccall
    def _resolve_displacement_8616(self) -> None:
        """Resolve displacement, rebasing through the entry-SP anchor if needed."""
        assert self.base_offset is not None
        self.displacement = self.base_offset + self.offset_total
        if not _has_stack_storage_evidence_for_displacement_8616(self.codegen, self.displacement, self.width):
            entry_sp_anchor = (
                machine_bp_offset_for_entry_sp_anchor_8616(self.codegen, self.offset_terms[0])
                if len(self.offset_terms) == 1
                else None
            )
            rebased_displacement = (
                entry_sp_anchor + self.offset_total
                if isinstance(entry_sp_anchor, int)
                else None
            )
            if (
                isinstance(rebased_displacement, int)
                and _has_stack_storage_evidence_for_displacement_8616(
                    self.codegen,
                    rebased_displacement,
                    self.width,
                )
            ):
                self.displacement = rebased_displacement
                self.codegen._inertia_entry_sp_stack_anchor_rebased_count_8616 = (
                    int(getattr(self.codegen, "_inertia_entry_sp_stack_anchor_rebased_count_8616", 0) or 0)
                    + 1
                )

    @cython.ccall
    def _final_gate_8616(self) -> cython.bint:
        """Refuse when no stack fact or inferred alias evidence backs the access."""
        facts: object
        region: object
        region = getattr(getattr(self.codegen, "cfunc", None), "addr", None)
        facts = _stack_storage_facts_for_segmented_address_8616("ss", self.displacement, self.width, region=region)
        try:
            direct_sp_frame_carrier = bool(self.codegen._inertia_allow_direct_sp_for_callee_save_spill)
        except AttributeError:
            direct_sp_frame_carrier = False
        direct_sp_frame_carrier = bool(
            direct_sp_frame_carrier
            and len(self.offset_terms) == 1
            and _expr_register_name_8616(self.offset_terms[0], self.project) == "sp"
        )
        if (facts is None or facts.identity is None) and not direct_sp_frame_carrier:
            _log_refusal_8616(self.codegen, "no_stack_facts", displacement=self.displacement, width=self.width, region=region)
            return False
        if self.inferred_ss_from_stack_fact and not _has_stack_storage_evidence_for_displacement_8616(
            self.codegen, self.displacement, self.width
        ):
            _log_refusal_8616(self.codegen, "no_inferred_ss_stack_alias_fact", displacement=self.displacement, width=self.width)
            return False
        return True

    @cython.ccall
    def match_8616(self) -> RealModeLinearStackAccess8616 | None:
        """Run the SS-linear access match, refusing without proof."""
        native_offset: object
        terms: object
        if not hasattr(self.codegen, "_inertia_ss_segment_inferred_from_stack_offset_count"):
            self.codegen._inertia_ss_segment_inferred_from_stack_offset_count = 0

        self.node = _strip_casts_8616(self.node)
        if not isinstance(self.node, structured_c.CUnaryOp) or self.node.op != "Dereference":
            return None
        access_width = _dereference_access_width_bytes_8616(self.node)
        self.width = access_width

        terms = _flatten_signed_terms_8616(self.node.operand)
        if terms is None:
            return None
        terms = _expand_virtual_linear_address_carrier_terms_8616(terms, self.project, self.codegen)
        if not self._classify_terms_8616(terms):
            return None
        self._infer_ss_segment_8616()
        if self._refused_on_segment_shape_8616():
            return None
        if not self._resolve_base_offset_8616():
            return None
        self._rebase_absolute_anchor_8616()
        if not self._ss_offset_alias_ok_8616():
            return None
        self._resolve_displacement_8616()
        if not self._final_gate_8616():
            return None
        native_offset = (
            native_entry_sp_offset_for_anchor_8616(self.offset_terms[0])
            if len(self.offset_terms) == 1 and proven_bp_entry_sp_delta_8616(self.codegen) is None else None
        )
        entry_sp_offset = (
            _canonical_stack_offset_8616(native_offset + self.offset_total) if native_offset is not None else None
        )
        return RealModeLinearStackAccess8616(self.displacement, self.width, entry_sp_offset=entry_sp_offset)


@cython.ccall
def match_stable_ss_linear_stack_access_8616(
    node: StructuredAstValue, project: AngrProjectValue, codegen: StructuredCodegenValue
) -> RealModeLinearStackAccess8616 | None:
    """Match a dereference of ``(ss << 4) + stack_offset`` with stack proof."""
    return _SsLinearMatch8616(node=node, project=project, codegen=codegen).match_8616()


def match_stable_ds_es_linear_global_access_8616(
    node: StructuredAstValue, project: AngrProjectValue, codegen: StructuredCodegenValue
) -> RealModeLinearGlobalAddress8616 | None:
    """Match a dereference of ``(ds << 4) + addr`` or ``(es << 4) + addr``."""

    def _impl() -> StructuredAstValue:
        decomposed: object
        segment_name: object
        width: object
        width_bits: object
        nonlocal node
        node = _strip_casts_8616(node)
        if not isinstance(node, structured_c.CUnaryOp) or node.op != "Dereference":
            return None

        decomposed = _decompose_linear_global_terms_8616(node.operand, project, codegen=codegen)
        if decomposed is None:
            return None
        segment_name, displacement, residual_terms = decomposed

        if segment_name in {"ds", "es"}:
            width_bits = getattr(getattr(node, "type", None), "size", None)
            width = max(width_bits // 8, 1) if isinstance(width_bits, int) and width_bits > 0 else None
            if width is None:
                inferred_width = _global_size_from_displacement_8616(codegen, displacement)
                if isinstance(inferred_width, int) and inferred_width > 0:
                    width = inferred_width
            return RealModeLinearGlobalAddress8616(
                segment_name=segment_name,
                displacement=displacement,
                residual_terms=tuple(residual_terms),
                width=width,
            )

        if segment_name is not None or not _global_displacement_known_8616(codegen, displacement):
            return None

        width_bits = getattr(getattr(node, "type", None), "size", None)
        width = max(width_bits // 8, 1) if isinstance(width_bits, int) and width_bits > 0 else None
        if width is None:
            inferred_width = _global_size_from_displacement_8616(codegen, displacement)
            if isinstance(inferred_width, int) and inferred_width > 0:
                width = inferred_width
        return RealModeLinearGlobalAddress8616(
            segment_name="segless",
            displacement=displacement,
            residual_terms=tuple(residual_terms),
            width=width,
        )

    return cast(RealModeLinearGlobalAddress8616 | None, _impl())


@cython.ccall
def _address_projection_term_is_safe_8616(node: StructuredAstValue) -> cython.bint:
    expr: object
    allowed_unary = {"Neg", "BitNot", "Reference"}
    allowed_binary = {"Add", "Sub", "Mul", "Shl", "Shr", "And", "Or", "Xor"}
    pending: list[StructuredAstValue] = [_strip_casts_8616(node)]
    seen: set[cython.longlong] = set()
    while pending:
        expr = _strip_casts_8616(pending.pop())
        if expr is None:
            return False
        expr_id = id(expr)
        if expr_id in seen:
            return False
        seen.add(expr_id)
        if _constant_value_8616(expr) is not None:
            continue
        if isinstance(expr, structured_c.CVariable):
            continue
        if isinstance(expr, structured_c.CUnaryOp) and expr.op in allowed_unary:
            pending.append(expr.operand)
            continue
        if isinstance(expr, structured_c.CBinaryOp) and expr.op in allowed_binary:
            pending.append(expr.rhs)
            pending.append(expr.lhs)
            continue
        return False
    return True


def _contains_materialized_global_reference_8616(node: StructuredAstValue) -> cython.bint:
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
            variable = getattr(expr.operand, "variable", None)
            if isinstance(variable, SimMemoryVariable):
                return True
            pending.append(expr.operand)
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


def _return_register_virtual_name_8616(node: StructuredAstValue, project: AngrProjectValue) -> object:
    _ax_size: object
    ax_reg: object
    child: object
    current: object
    name: object
    seq: object
    attr: object
    ax_reg, _ax_size = getattr(getattr(project, "arch", None), "registers", {}).get("ax", (None, None))
    pending = [_strip_casts_8616(node)]
    seen: set[cython.longlong] = set()
    while pending:
        current = _strip_casts_8616(pending.pop())
        if current is None:
            continue
        current_id = id(current)
        if current_id in seen:
            continue
        seen.add(current_id)
        name = _return_ax_name_8616(current, ax_reg)
        if name is not None:
            return name
        for attr in ("lhs", "rhs", "operand", "expr", "cond", "iftrue", "iffalse"):
            child = getattr(current, attr, None)
            if child is not None:
                pending.append(child)
        for attr in ("operands", "args"):
            seq = getattr(current, attr, None)
            if seq:
                pending.extend(item for item in iter(seq) if item is not None)
    return None


@cython.ccall
def _return_ax_name_8616(current: StructuredAstValue, ax_reg: StructuredAstValue) -> object:
    """Return the vvar name for an ax-carrier node, else None."""
    dirty: object
    varid: object
    dirty = getattr(current, "dirty", None)
    if dirty is not None:
        reg = _dirty_reg_offset_8616(dirty)
        varid = getattr(dirty, "varid", None)
        if isinstance(ax_reg, int) and reg == ax_reg and isinstance(varid, int):
            return f"vvar_{varid}"
    if isinstance(current, structured_c.CVariable):
        variable = current.variable
        if isinstance(variable, SimRegisterVariable):
            reg = variable.reg
            name = current.name or variable.name
            if isinstance(ax_reg, int) and reg == ax_reg and isinstance(name, str) and name.startswith("vvar_"):
                return name
    return None


@cython.ccall
def _return_rhs_is_safe_8616(expr: StructuredAstValue) -> cython.bint:
    expr = _strip_casts_8616(expr)
    if isinstance(expr, (structured_c.CConstant, structured_c.CVariable, structured_c.CDirtyExpression)):
        return True
    if isinstance(expr, structured_c.CTypeCast):
        return _return_rhs_is_safe_8616(expr.expr)
    if isinstance(expr, structured_c.CUnaryOp):
        return expr.op != "Dereference" and _return_rhs_is_safe_8616(expr.operand)
    if isinstance(expr, structured_c.CBinaryOp):
        return _return_rhs_is_safe_8616(expr.lhs) and _return_rhs_is_safe_8616(expr.rhs)
    return False


@cython.ccall
def _materialize_return_retval_8616(
    node: structured_c.CReturn, codegen: StructuredCodegenValue, project: AngrProjectValue
) -> cython.bint:
    """Substitute a proven ax-carrier return value with its safe assignment RHS."""
    rhs: object
    virtual_name: object
    virtual_name = _return_register_virtual_name_8616(node.retval, project)
    if virtual_name is None:
        return False
    rhs = _single_assignment_rhs_for_virtual_name_8616(codegen, virtual_name)
    if rhs is None or not _return_rhs_is_safe_8616(rhs):
        return False
    node.retval = rhs
    codegen._inertia_return_register_materialized_count = (
        int(getattr(codegen, "_inertia_return_register_materialized_count", 0) or 0) + 1
    )
    return True


@cython.ccall
def _materialize_return_register_assignments_8616(codegen: StructuredCodegenValue, project: AngrProjectValue) -> cython.bint:
    node: object
    root: object
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if root is None:
        return False
    changed = False
    stack = [root]
    seen: set[cython.longlong] = set()
    while stack:
        node = stack.pop()
        if node is None:
            continue
        node_id = id(node)
        if node_id in seen:
            continue
        seen.add(node_id)
        if isinstance(node, structured_c.CReturn) and _materialize_return_retval_8616(
            node, codegen, project
        ):
            changed = True
            continue
        _push_return_walk_children_8616(node, stack)
    return changed


_RETURN_WALK_CHILD_ATTRS_8616 = ("statements", "body", "else_node", "condition_and_nodes", "condition", "init", "iteration")


@cython.ccall
def _push_return_walk_children_8616(node: StructuredAstValue, stack: object) -> None:
    """Push statement/child nodes for the return-assignment walk."""
    value: object
    attr: object
    item: object
    for attr in _RETURN_WALK_CHILD_ATTRS_8616:
        value = getattr(node, attr, None)
        if value is None:
            continue
        if isinstance(value, list | tuple):
            for item in reversed(tuple(value)):
                if isinstance(item, tuple):
                    stack.extend(reversed(item))
                else:
                    stack.append(item)
        else:
            stack.append(value)


@cython.ccall
def _op_reg_id_8616(insn: StructuredAstValue, index: cython.longlong) -> int | None:
    operands: object
    reg: object
    operands = getattr(insn, "operands", None)
    if operands is None or len(operands) <= index:
        return None
    operand = operands[index]
    if getattr(operand, "type", None) != 1:
        return None
    reg = getattr(operand, "reg", None)
    return int(reg) if isinstance(reg, int) else None


@cython.ccall
def _is_mov_sp_bp_8616(insn: StructuredAstValue) -> cython.bint:
    if operator.ne(getattr(insn, "id", None), X86_INS_MOV):
        return False
    return bool(operator.eq(_op_reg_id_8616(insn, 0), X86_REG_SP) and operator.eq(_op_reg_id_8616(insn, 1), X86_REG_BP))


@cython.ccall
def _is_function_return_instruction_8616(insn: StructuredAstValue) -> cython.bint:
    """Recognize decoded near and far returns through Capstone semantics."""
    return bool(
        operator.eq(getattr(insn, "id", None), X86_INS_RET)
        or X86_GRP_RET in frozenset(getattr(insn, "groups", ()) or ())
    )


@cython.ccall
def _decode_insn_cache_entry_8616(
    project: AngrProjectValue, function_addr: cython.longlong, limit: cython.longlong, function: object
) -> tuple[dict[StructuredAstValue, StructuredAstValue], StructuredAstValue, StructuredAstValue]:
    """Return (cache, key, hit) for the RET-terminated decode cache."""
    cache: object
    cached: object
    cache = getattr(project, "_inertia_decode_function_insns_cache_8616", None)
    if not isinstance(cache, dict):
        cache = {}
        with contextlib.suppress(Exception):
            project._inertia_decode_function_insns_cache_8616 = cache
    key = (
        (int(function_addr), int(limit), id(function))
        if function is not None
        else (int(function_addr), int(limit))
    )
    cached = cache.get(key)
    return cache, key, cached if isinstance(cached, tuple) else None


@cython.ccall
def _resolve_decode_function_8616(
    project: AngrProjectValue, function_addr: cython.longlong, function: object
) -> StructuredAstValue | None:
    """Resolve function metadata from the knowledge base when absent."""
    funcs: object
    if function is None:
        funcs = getattr(getattr(project, "kb", None), "functions", None)
        if funcs is not None:
            with contextlib.suppress(Exception):
                function = funcs.function(addr=function_addr, create=False)
    if function is None:
        if os.environ.get("INERTIA_DEBUG_CALLEE_SAVE_PRUNE") == "1":
            log.warning("[callee-save-prune] no function metadata at %#x", function_addr)
        return None
    return function


def _ordered_ret_terminated_insns_8616(
    project: AngrProjectValue, function: StructuredAstValue
) -> tuple[tuple[StructuredAstValue, ...], list[StructuredAstValue]]:
    """Return (all decoded insns, insns through the first RET)."""
    insn: object
    block: object
    wrapper: object
    blocks = _direct_global_update_blocks_8616(project, function)
    insns = []
    for block in blocks:
        for wrapper in _capstone_insns_for_direct_global_update_8616(project, block):
            insn = getattr(wrapper, "insn", wrapper)
            if isinstance(getattr(insn, "address", None), int):
                insns.append(insn)
    ordered = []
    for insn in sorted(insns, key=lambda item: int(getattr(item, "address", 0) or 0)):
        ordered.append(insn)
        if _is_function_return_instruction_8616(insn):
            break
    return tuple(blocks), ordered


def _decode_function_insns_at_8616(
    project: AngrProjectValue,
    function_addr: cython.longlong,
    *,
    limit: cython.longlong = 0x100,
    function: StructuredAstValue | None = None,
) -> object:
    """Return a complete function decode, caching only RET-terminated evidence."""
    cached: object
    debug = os.environ.get("INERTIA_DEBUG_CALLEE_SAVE_PRUNE") == "1"
    cache, key, cached = _decode_insn_cache_entry_8616(project, function_addr, limit, function)
    if cached is not None:
        return cast("tuple[StructuredAstValue, ...]", cached)

    function = _resolve_decode_function_8616(project, function_addr, function)
    if function is None:
        return ()

    blocks, ordered = _ordered_ret_terminated_insns_8616(project, function)
    if not any(_is_function_return_instruction_8616(insn) for insn in iter(ordered)):
        if debug:
            log.warning(
                "[callee-save-prune] incomplete decode addr=%#x blocks=%d insns=%d first=%r last=%r",
                function_addr,
                len(blocks),
                len(ordered),
                getattr(ordered[0], "address", None) if ordered else None,
                getattr(ordered[-1], "address", None) if ordered else None,
            )
        return ()
    result = tuple(ordered)
    cache[key] = result
    return result


@cython.ccall
def _decode_function_insns_8616(
    project: AngrProjectValue,
    function_addr: cython.longlong,
    *,
    limit: cython.longlong = 0x100,
    function: StructuredAstValue | None = None,
) -> object:
    """Decode one function through its current and original linear addresses."""
    delta: object
    insns = _decode_function_insns_at_8616(
        project,
        function_addr,
        limit=limit,
        function=function,
    )
    if insns:
        return insns
    if function is not None:
        insns = _decode_function_insns_at_8616(project, function_addr, limit=limit)
        if insns:
            return insns
    delta = getattr(project, "_inertia_original_linear_delta", None)
    if isinstance(delta, int):
        return _decode_function_insns_at_8616(project, function_addr + delta, limit=limit)
    return ()


@cython.ccall
def _callee_save_cache_8616(project: AngrProjectValue) -> object:
    """Return the project-owned callee-save name cache, creating it once."""
    cache: object
    cache = getattr(project, "_inertia_callee_saved_register_names_cache_8616", None)
    if not isinstance(cache, dict):
        cache = {}
        with contextlib.suppress(Exception):
            project._inertia_callee_saved_register_names_cache_8616 = cache
    return cache


@cython.ccall
def _normalized_function_insns_8616(
    decoded_insns: StructuredAstValue,
) -> tuple[StructuredAstValue, ...]:
    """Dedup decoded instructions by (address, id), preserving order."""
    address: object
    instruction_id: object
    insn: object
    normalized_insns: list[StructuredAstValue] = []
    seen_instruction_keys: set[tuple[cython.longlong, cython.longlong]] = set()
    for insn in decoded_insns:
        address = getattr(insn, "address", None)
        instruction_id = getattr(insn, "id", None)
        if not isinstance(address, int) or not isinstance(instruction_id, int):
            continue
        key = (address, instruction_id)
        if key in seen_instruction_keys:
            continue
        seen_instruction_keys.add(key)
        normalized_insns.append(insn)
    return tuple(normalized_insns)


@cython.ccall
def _callee_save_pushes_8616(
    insns: object, preservable: object
) -> object:
    """Collect pushed preservable registers before the first return."""
    insn: object
    pushed: list[str] = []
    for insn in insns:
        if operator.eq(getattr(insn, "id", None), X86_INS_PUSH):
            reg_id = _op_reg_id_8616(insn, 0)
            if isinstance(reg_id, int):
                reg_name = insn.reg_name(reg_id)
                if reg_name in preservable:
                    pushed.append(reg_name)
        if _is_function_return_instruction_8616(insn):
            break
    return pushed


@cython.ccall
def _callee_save_restores_8616(
    insns: object,
    ret_index: cython.longlong,
    preservable: object,
) -> object:
    """Collect restored registers whose values stay live until the return."""
    canonical_name: object
    insn_id: object
    insn: object
    written_register_id: object
    canonical_register_names = {
        "al": "ax",
        "ah": "ax",
        "bl": "bx",
        "bh": "bx",
        "cl": "cx",
        "ch": "cx",
        "dl": "dx",
        "dh": "dx",
    }
    restored: list[str] = []
    registers_written_after: set[str] = set()
    for insn in reversed(insns[:ret_index]):
        insn_id = getattr(insn, "id", None)
        if operator.eq(insn_id, X86_INS_POP):
            reg_id = _op_reg_id_8616(insn, 0)
            if isinstance(reg_id, int) and reg_id != X86_REG_BP:
                reg_name = insn.reg_name(reg_id)
                canonical_name = canonical_register_names.get(reg_name, reg_name)
                if canonical_name in preservable and canonical_name not in registers_written_after:
                    restored.append(canonical_name)
                if canonical_name in preservable:
                    registers_written_after.add(canonical_name)
            continue
        try:
            _read_registers, written_register_ids = insn.regs_access()
        except (AttributeError, TypeError):
            written_register_ids = ()
        for written_register_id in written_register_ids:
            if not isinstance(written_register_id, int):
                continue
            written_name = insn.reg_name(written_register_id)
            canonical_name = canonical_register_names.get(written_name, written_name)
            if canonical_name in preservable:
                registers_written_after.add(canonical_name)
    return restored


def _callee_saved_register_names_from_frame_evidence_8616(
    project: AngrProjectValue,
    function_addr: cython.longlong,
    *,
    function: StructuredAstValue | None = None,
) -> object:
    """Return exact push/pop-proven explicitly preserved general registers.

    Negative results remain uncached because function discovery may still be
    extending the CFG and instruction extent during Structuring retries.
    """
    cached: object
    ret_index: object
    debug = os.environ.get("INERTIA_DEBUG_CALLEE_SAVE_PRUNE") == "1"
    cache = _callee_save_cache_8616(project)
    cache_key = (int(function_addr), id(function)) if function is not None else int(function_addr)
    cached = cache.get(cache_key)
    if isinstance(cached, frozenset):
        return cached
    decoded_insns = _decode_function_insns_8616(
        project,
        function_addr,
        function=function,
    )
    insns = _normalized_function_insns_8616(decoded_insns)
    if debug:
        log.warning(
            "[callee-save-prune] decoded func=%#x count=%d first=%r last=%r",
            function_addr,
            len(insns),
            getattr(insns[0], "address", None) if insns else None,
            getattr(insns[-1], "address", None) if insns else None,
        )
    if not insns:
        return frozenset()
    preservable = frozenset({"ax", "bx", "cx", "dx", "si", "di", "ds", "es"})
    pushed = _callee_save_pushes_8616(insns, preservable)
    if debug:
        log.warning("[callee-save-prune] decoded pushes=%r", tuple(pushed))
    if not pushed:
        return frozenset()

    ret_index = next(
        (
            idx
            for idx, insn in builtins.iter(enumerate(insns))
            if _is_function_return_instruction_8616(insn)
        ),
        None,
    )
    if ret_index is None:
        return frozenset()
    restored = _callee_save_restores_8616(insns, ret_index, preservable)
    if debug:
        log.warning("[callee-save-prune] decoded restores=%r ret_index=%r", tuple(restored), ret_index)
    if not restored:
        return frozenset()
    result = frozenset(set(pushed) & set(restored))
    if result:
        cache[cache_key] = result
    return result


@cython.ccall
def _expr_register_name_8616(node: StructuredAstValue, project: AngrProjectValue) -> object:
    del project
    register_name = physical_register_name_8616(_strip_casts_8616(node))
    return register_name if isinstance(register_name, str) else None


@cython.ccall
def _statement_ins_addr_8616(stmt: StructuredAstValue) -> int | None:
    ins_addr: object
    tags: object
    tags = copy_structured_tags_8616(getattr(stmt, "tags", None))
    if tags is not None:
        ins_addr = tags.get("ins_addr")
        if isinstance(ins_addr, int):
            return ins_addr
    ins_addr = getattr(stmt, "ins_addr", None)
    return ins_addr if isinstance(ins_addr, int) else None


@cython.ccall
def _round_trip_callee_saved_regs_8616(decoded_insns: StructuredAstValue) -> frozenset[str]:
    """Return registers with both a PUSH and a POP in the function prologue."""
    instruction_id: object
    insn: object
    preservable = frozenset({"ax", "bx", "cx", "dx", "si", "di", "ds", "es"})
    pushed: set[str] = set()
    popped: set[str] = set()
    for insn in decoded_insns:
        instruction_id = getattr(insn, "id", None)
        if instruction_id not in {X86_INS_PUSH, X86_INS_POP}:
            continue
        reg_id = _op_reg_id_8616(insn, 0)
        if not isinstance(reg_id, int):
            continue
        register_name = insn.reg_name(reg_id)
        if register_name not in preservable:
            continue
        (pushed if operator.eq(instruction_id, X86_INS_PUSH) else popped).add(register_name)
    return frozenset(pushed & popped)


@cython.ccall
def _frame_instruction_roles_8616(
    frame_pairs: StructuredAstValue,
    runtime_gp_names: StructuredAstValue,
) -> object:
    """Map frame push/pop instruction addresses to their owning pairs."""
    pair: object
    roles: dict[cython.longlong, tuple[CalleeSavedFramePair8616, CalleeSavedFrameInstructionRole8616]] = {}
    for pair in frame_pairs:
        runtime_owned = (
            pair.register_name in {"ds", "es"}
            or runtime_gp_live_in_name_8616(pair.register_name) in runtime_gp_names
        )
        if runtime_owned:
            continue
        roles[pair.push_addr] = (
            pair,
            CalleeSavedFrameInstructionRole8616.PUSH,
        )
        roles[pair.pop_addr] = (
            pair,
            CalleeSavedFrameInstructionRole8616.POP,
        )
    return roles


@cython.ccall
def _callee_saved_prune_stats_8616(codegen: StructuredCodegenValue) -> object:
    """Return the codegen-owned spill-prune stats bucket, creating it once."""
    stats: object
    stats = getattr(codegen, "_inertia_callee_saved_spill_prune_stats", None)
    if not isinstance(stats, dict):
        stats = {
            "candidates": 0,
            "pruned": 0,
            "refused": 0,
            "raw_fact_count": 0,
            "normalized_fact_count": 0,
            "classified_fact_count": 0,
            "materialized_count": 0,
            "failure_count": 0,
        }
        codegen._inertia_callee_saved_spill_prune_stats = stats
    return stats


def _iter_callee_frame_statements_8616(statements: object) -> object:
    """Yield each statement in order, descending into the child containers."""
    value: object
    body: object
    item: object
    for stmt in builtins.iter(statements):
        yield stmt
        for attr in ("statements", "body", "else_node"):
            value = getattr(stmt, attr, None)
            if isinstance(value, structured_c.CStatements):
                yield from _iter_callee_frame_statements_8616(value.statements)
            elif isinstance(value, list):
                yield from _iter_callee_frame_statements_8616(value)
        for item in builtins.iter(getattr(stmt, "condition_and_nodes", None) or ()):
            if isinstance(item, tuple) and len(item) >= 2:
                body = item[1]
                if isinstance(body, structured_c.CStatements):
                    yield from _iter_callee_frame_statements_8616(body.statements)


@cython.ccall
def _callee_frame_storage_identity_8616(variable: object) -> tuple:
    """Return the value identity of one C variable, independent of node instances.

    Frame bookkeeping and its readers rarely share a variable object, so
    identity is taken from what the variable denotes: a temporary number, a
    register, a stack slot or a runtime-state memory lane. A variable of any
    other kind keeps its object identity, which never merges two storages.
    """
    if isinstance(variable, SimTemporaryVariable):
        return ("tmp", variable.tmp_id)
    if isinstance(variable, SimRegisterVariable):
        return ("reg", variable.reg, variable.size)
    if isinstance(variable, SimStackVariable):
        return ("stack", variable.base, variable.offset, variable.size)
    if isinstance(variable, SimMemoryVariable):
        return ("mem", variable.addr, variable.size, variable.region, variable.category)
    return ("var", id(variable))


@cython.ccall
def _callee_frame_stmt_defines_pair_register_8616(
    stmt: StructuredAstValue, register_name: object,
) -> cython.bint:
    """Return whether a frame assignment rewrites the pair's own register.

    The register restore at a POP keeps its original contract: the pair
    semantics already prove whether the restored value survives
    (``RESTORED_BEFORE_UPDATE`` prunes it even though a later statement
    rewrites the register). Only SP and temporary bookkeeping is left for
    the survivor liveness to decide about.
    """
    lhs = _strip_casts_8616(stmt.lhs)
    if not isinstance(lhs, structured_c.CVariable):
        return False
    name = runtime_gp_name_for_variable_8616(lhs.variable)
    if name is None:
        name = getattr(lhs.variable, "name", None)
    return isinstance(name, str) and operator.eq(name.lower(), str(register_name).lower())


@cython.ccall
def _callee_frame_lhs_identity_8616(stmt: StructuredAstValue) -> object:
    """Return the storage one frame assignment defines; ``None`` if not a plain variable."""
    lhs = _strip_casts_8616(stmt.lhs)
    if not isinstance(lhs, structured_c.CVariable):
        return None
    return _callee_frame_storage_identity_8616(lhs.variable)


def _callee_frame_bookkeeping_8616(
    statements: object, prune: _CalleeSavedSpillPrune8616,
) -> tuple:
    """Return (outside reads, frame bookkeeping) of a tree.

    Statements outside the frame pair contribute every storage they
    reference; a frame bookkeeping assignment contributes its identity, the
    storage it defines and the storage it reads. Frame stores contribute
    nothing: they are pruned unconditionally.
    """
    reads: set[tuple] = set()
    bookkeeping: list[tuple[cython.longlong, object, frozenset]] = []
    own_reads: set[tuple]
    node: object
    frame_owner: object
    for stmt in _iter_callee_frame_statements_8616(statements):
        if prune.is_frame_statement(stmt):
            frame_owner = prune.frame_instruction_roles.get(_statement_ins_addr_8616(stmt))
            if (
                not prune.is_store_candidate(stmt)
                and frame_owner is not None
                and not _callee_frame_stmt_defines_pair_register_8616(stmt, frame_owner[0].register_name)
            ):
                own_reads = set()
                for node in _iter_c_nodes_deep_8616(stmt):
                    if isinstance(node, structured_c.CVariable):
                        own_reads.add(_callee_frame_storage_identity_8616(node.variable))
                bookkeeping.append(
                    (id(stmt), _callee_frame_lhs_identity_8616(stmt), frozenset(own_reads))
                )
            continue
        for node in _iter_c_nodes_deep_8616(stmt):
            if isinstance(node, structured_c.CVariable):
                reads.add(_callee_frame_storage_identity_8616(node.variable))
    return reads, bookkeeping


def _callee_frame_live_bookkeeping_8616(
    statements: object, prune: _CalleeSavedSpillPrune8616,
) -> frozenset:
    """Return the identities of the frame bookkeeping a surviving statement still needs.

    A frame PUSH/POP also carries SP and register bookkeeping. A statement
    outside the frame pair may still read a carrier that bookkeeping defines
    (an ``add sp`` restore after a call reads the SP captured after the
    push). Bookkeeping whose storage reaches such a read stays, together
    with the bookkeeping defining what it reads; the rest of the pair is
    pruned as before. Every reference counts as a read: an uncertain
    carrier is kept, never dropped.
    """
    reads, bookkeeping = _callee_frame_bookkeeping_8616(statements, prune)
    keep: set[cython.longlong] = set()
    stmt_id: cython.longlong
    defined: object
    referenced: frozenset
    changed: cython.bint = True
    while changed:
        changed = False
        for stmt_id, defined, referenced in bookkeeping:
            if operator.contains(keep, stmt_id) or defined is None:
                continue
            if operator.contains(reads, defined):
                keep.add(stmt_id)
                reads.update(referenced)
                changed = True
    return frozenset(keep)


@cython.dataclasses.dataclass
class _CalleeSavedSpillPrune8616:
    """Remove exact push/pop-proven callee-save spill assignments."""

    codegen: StructuredCodegenValue
    project: AngrProjectValue
    saved_regs: StructuredAstValue
    frame_instruction_roles: object
    stats: object
    pruned_facts: object
    prior_facts: StructuredAstValue
    function_addr: cython.longlong
    changed: cython.bint = False
    #: Identities of the frame bookkeeping assignments a survivor still reads.
    live_bookkeeping: object = frozenset()

    @cython.ccall
    def carrier_storage(
        self,
        stmt: StructuredAstValue,
        pair: CalleeSavedFramePair8616,
        role: CalleeSavedFrameInstructionRole8616,
    ) -> tuple[CalleeSavedFrameCarrierKind8616, int | None, int | None]:
        """Classify the observable storage carried by one frame assignment."""
        access: object
        previous_allow_sp: object
        previous_offset_cache: object
        if role is not CalleeSavedFrameInstructionRole8616.PUSH:
            return CalleeSavedFrameCarrierKind8616.FRAME_BOOKKEEPING, None, None
        lhs = _strip_casts_8616(stmt.lhs)
        if operator.ne(_expr_register_name_8616(stmt.rhs, self.project), pair.register_name):
            return CalleeSavedFrameCarrierKind8616.FRAME_BOOKKEEPING, None, None
        if isinstance(lhs, structured_c.CVariable):
            variable = lhs.variable
            if isinstance(variable, SimStackVariable) and variable.base == "bp":
                return (
                    CalleeSavedFrameCarrierKind8616.STACK_SLOT_WRITE,
                    machine_bp_offset_for_stack_variable_8616(self.codegen, variable),
                    variable.size,
                )
            return CalleeSavedFrameCarrierKind8616.FRAME_BOOKKEEPING, None, None
        if not isinstance(lhs, structured_c.CUnaryOp) or lhs.op != "Dereference":
            return CalleeSavedFrameCarrierKind8616.FRAME_BOOKKEEPING, None, None
        previous_allow_sp = getattr(self.codegen, "_inertia_allow_direct_sp_for_callee_save_spill", False)
        previous_offset_cache = getattr(self.codegen, "_inertia_stack_offset_cache", None)
        self.codegen._inertia_allow_direct_sp_for_callee_save_spill = True
        self.codegen._inertia_stack_offset_cache = None
        try:
            access = match_stable_ss_linear_stack_access_8616(lhs, self.project, self.codegen)
        finally:
            self.codegen._inertia_allow_direct_sp_for_callee_save_spill = previous_allow_sp
            self.codegen._inertia_stack_offset_cache = previous_offset_cache
        if access is None:
            return CalleeSavedFrameCarrierKind8616.FRAME_BOOKKEEPING, None, None
        return (
            CalleeSavedFrameCarrierKind8616.SEGMENTED_STACK_WRITE,
            access.displacement,
            access.width,
        )

    @cython.ccall
    def is_frame_statement(self, stmt: StructuredAstValue) -> cython.bint:
        """Return whether an assignment is tagged with a frame-pair instruction."""
        ins_addr: object
        if not isinstance(stmt, structured_c.CAssignment):
            return False
        ins_addr = _statement_ins_addr_8616(stmt)
        return isinstance(ins_addr, int) and ins_addr in self.frame_instruction_roles

    @cython.ccall
    def is_store_candidate(self, stmt: StructuredAstValue) -> cython.bint:
        """Return whether a statement is a frame-pair store, without recording a fact."""
        if not isinstance(stmt, structured_c.CAssignment):
            return False
        ins_addr = _statement_ins_addr_8616(stmt)
        if not isinstance(ins_addr, int):
            return False
        frame_owner = self.frame_instruction_roles.get(ins_addr)
        if frame_owner is None:
            return False
        pair, role = frame_owner
        carrier_kind, _displacement, _width = self.carrier_storage(stmt, pair, role)
        return carrier_kind in {
            CalleeSavedFrameCarrierKind8616.STACK_SLOT_WRITE,
            CalleeSavedFrameCarrierKind8616.SEGMENTED_STACK_WRITE,
        }

    @cython.ccall
    def is_prunable(self, stmt: StructuredAstValue) -> cython.bint:
        """Check whether a statement is a proven frame spill to drop."""
        frame_owner: object
        if not isinstance(stmt, structured_c.CAssignment):
            return False
        ins_addr = _statement_ins_addr_8616(stmt)
        if not isinstance(ins_addr, int):
            return False
        frame_owner = self.frame_instruction_roles.get(ins_addr)
        if frame_owner is not None:
            pair, role = frame_owner
            pair_semantics = (
                CalleeSavedFramePairSemantics8616.PRESERVED
                if pair.register_name in self.saved_regs
                else CalleeSavedFramePairSemantics8616.RESTORED_BEFORE_UPDATE
            )
            carrier_kind, displacement, access_width = self.carrier_storage(stmt, pair, role)
            if (
                carrier_kind is CalleeSavedFrameCarrierKind8616.FRAME_BOOKKEEPING
                and operator.contains(self.live_bookkeeping, id(stmt))
            ):
                # The frame pair's SP/register bookkeeping defines a carrier a
                # surviving statement still reads (an ``add sp`` restore after
                # a call reads the SP captured after the push). Dropping it
                # would leave that read dangling, so the bookkeeping stays and
                # the emulated SP keeps tracking the machine's.
                self.stats["kept_live_bookkeeping"] = int(
                    self.stats.get("kept_live_bookkeeping", 0) or 0
                ) + 1
                return False
            self.stats["raw_fact_count"] = int(self.stats.get("raw_fact_count", 0) or 0) + 1
            self.stats["normalized_fact_count"] = int(self.stats.get("normalized_fact_count", 0) or 0) + 1
            self.stats["classified_fact_count"] = int(self.stats.get("classified_fact_count", 0) or 0) + 1
            self.stats["candidates"] = int(self.stats.get("candidates", 0) or 0) + 1
            self.pruned_facts.append(
                CalleeSavedFramePruneFact8616(
                    function_addr=self.function_addr,
                    register_name=pair.register_name,
                    push_addr=pair.push_addr,
                    pop_addr=pair.pop_addr,
                    instruction_addr=ins_addr,
                    carrier_ordinal=len(self.prior_facts) + len(self.pruned_facts),
                    instruction_role=role,
                    carrier_kind=carrier_kind,
                    stack_displacement=displacement,
                    access_width=access_width,
                    pair_semantics=pair_semantics,
                )
            )
            return True
        return False

    @cython.ccall
    def rewrite_statement_list(self, statements: object) -> None:
        """Drop prunable assignments and recurse into statement containers."""
        stmt: object
        kept = []
        for stmt in statements:
            if self.is_prunable(stmt):
                self.stats["pruned"] = int(self.stats.get("pruned", 0) or 0) + 1
                self.stats["materialized_count"] = int(self.stats.get("materialized_count", 0) or 0) + 1
                self.changed = True
                continue
            kept.append(stmt)
        if operator.ne(len(kept), len(statements)):
            statements[:] = kept
        for stmt in tuple(kept):
            self._rewrite_stmt_children_8616(stmt)

    @cython.ccall
    def _rewrite_stmt_children_8616(self, stmt: StructuredAstValue) -> None:
        """Recurse the rewrite into a statement's child containers."""
        condition_nodes: object
        value: object
        attr: object
        item: object
        for attr in ("statements", "body", "else_node"):
            value = getattr(stmt, attr, None)
            if isinstance(value, structured_c.CStatements):
                self.rewrite_statement_list(value.statements)
            elif isinstance(value, list):
                self.rewrite_statement_list(value)
        condition_nodes = getattr(stmt, "condition_and_nodes", None)
        if isinstance(condition_nodes, list | tuple):
            for item in condition_nodes:
                if isinstance(item, tuple) and len(item) >= 2:
                    body = item[1]
                    if isinstance(body, structured_c.CStatements):
                        self.rewrite_statement_list(body.statements)


@cython.ccall
def _remove_callee_saved_stack_spills_8616(
    codegen: StructuredCodegenValue,
    project: AngrProjectValue,
    *,
    function: StructuredAstValue | None = None,
) -> cython.bint:
    """Remove exact push/pop-proven callee-save spill assignments."""
    function_addr: object
    root: object
    function_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    if not isinstance(function_addr, int):
        return False
    saved_regs = _callee_saved_register_names_from_frame_evidence_8616(
        project,
        function_addr,
        function=function,
    )
    decoded_insns = _decode_function_insns_8616(
        project,
        function_addr,
        function=function,
    )
    round_trip_regs = _round_trip_callee_saved_regs_8616(decoded_insns)
    if os.environ.get("INERTIA_DEBUG_CALLEE_SAVE_PRUNE"):
        log.warning(
            "[callee-save-prune] func=%#x saved_regs=%r round_trip_regs=%r",
            function_addr,
            sorted(saved_regs),
            sorted(round_trip_regs),
        )
    if not round_trip_regs:
        return False
    frame_pairs = callee_saved_frame_pairs_8616(decoded_insns, round_trip_regs)
    runtime_gp_names = runtime_gp_state_names_8616(codegen)
    frame_instruction_roles = _frame_instruction_roles_8616(frame_pairs, runtime_gp_names)
    stats = _callee_saved_prune_stats_8616(codegen)

    try:
        prior_record = codegen._inertia_callee_saved_frame_prune_record_8616
    except AttributeError:
        prior_record = None
    prior_facts = (
        prior_record.evidence
        if isinstance(prior_record, CalleeSavedFramePruneRecord8616)
        else ()
    )
    pruned_facts: list[CalleeSavedFramePruneFact8616] = []
    prune = _CalleeSavedSpillPrune8616(
        codegen=codegen,
        project=project,
        saved_regs=saved_regs,
        frame_instruction_roles=frame_instruction_roles,
        stats=stats,
        pruned_facts=pruned_facts,
        prior_facts=prior_facts,
        function_addr=function_addr,
    )

    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if isinstance(root, structured_c.CStatements):
        frame_statements = root.statements
    elif isinstance(root, list):
        frame_statements = root
    else:
        frame_statements = ()
    prune.live_bookkeeping = _callee_frame_live_bookkeeping_8616(frame_statements, prune)
    if isinstance(root, structured_c.CStatements):
        prune.rewrite_statement_list(root.statements)
    elif isinstance(root, list):
        prune.rewrite_statement_list(root)
    if pruned_facts:
        codegen._inertia_callee_saved_frame_prune_record_8616 = (
            CalleeSavedFramePruneRecord8616.closed(tuple(prior_facts) + tuple(pruned_facts))
        )
    return prune.changed


@cython.ccall
def prune_callee_saved_stack_spills_8616(
    codegen: StructuredCodegenValue,
    project: AngrProjectValue,
    *,
    function: StructuredAstValue | None = None,
) -> cython.bint:
    """Replay binary frame-evidence pruning after structured AST regeneration."""
    return _remove_callee_saved_stack_spills_8616(
        codegen,
        project,
        function=function,
    )


@cython.ccall
def materialize_proven_control_stack_escape_8616(
    codegen: StructuredCodegenValue,
    project: AngrProjectValue,
    *,
    function: StructuredAstValue | None = None,
) -> cython.bint:
    """Materialize an exact entry-POP/terminal-RET non-local escape."""
    fact: object
    function_addr: object
    function_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    if not isinstance(function_addr, int):
        return False
    fact = classify_control_stack_escape_8616(
        _decode_function_insns_8616(
            project,
            function_addr,
            function=function,
        ),
        function_addr,
    )
    return bool(fact is not None and materialize_control_stack_escape_8616(codegen, fact))


@cython.ccall
def match_stable_ds_es_linear_global_address_8616(
    node: StructuredAstValue, project: AngrProjectValue, codegen: StructuredCodegenValue
) -> RealModeLinearGlobalAddress8616 | None:
    """Match an address-valued ``(ds << 4) + base + projection`` expression."""
    decomposed: object
    segment_name: object
    node = _strip_casts_8616(node)
    if isinstance(node, structured_c.CUnaryOp) and node.op == "Dereference":
        return None
    if _contains_materialized_global_reference_8616(node):
        return None

    decomposed = _decompose_linear_global_terms_8616(node, project, codegen=codegen)
    if decomposed is None:
        return None
    segment_name, displacement, residual_terms = decomposed

    if segment_name in {"ds", "es"}:
        return RealModeLinearGlobalAddress8616(
            segment_name=segment_name,
            displacement=displacement,
            residual_terms=tuple(residual_terms),
            width=None,
        )

    if segment_name is not None or not residual_terms or not _global_displacement_known_8616(codegen, displacement):
        return None
    return RealModeLinearGlobalAddress8616(
        segment_name="segless",
        displacement=displacement & 0xFFFF,
        residual_terms=tuple(residual_terms),
        width=None,
    )


@cython.dataclasses.dataclass
class _DsEsGlobalDerefRun8616:
    """One DS/ES-linear global dereference lowering walk over a structured tree."""

    codegen: StructuredAstValue
    project: StructuredAstValue
    changed: cython.bint = False
    seen: object = field(default_factory=set)

    @cython.ccall
    def _rebind_stack_entry_to_global_8616(
        self,
        variables_in_use: object,
        variable: StructuredAstValue,
        cvar: StructuredAstValue,
        addr: cython.longlong,
        name: object,
        scalar_width: cython.longlong,
        target_type: StructuredAstValue,
    ) -> StructuredAstValue:
        """Replace a same-displacement stack entry with a global memory cvar."""
        unified: object
        replacement = SimMemoryVariable(
            addr,
            scalar_width,
            name=name,
            region=getattr(self.codegen.cfunc, "addr", None),
        )
        replacement_type = getattr(cvar, "variable_type", None) or target_type
        replacement_cvar = structured_c.CVariable(
            replacement, variable_type=replacement_type, codegen=self.codegen
        )
        variables_in_use.pop(variable, None)
        variables_in_use[replacement] = replacement_cvar
        unified = getattr(self.codegen.cfunc, "unified_local_vars", None)
        if isinstance(unified, dict):
            unified.pop(variable, None)
            unified[replacement] = {(replacement_cvar, getattr(replacement_cvar, "variable_type", None))}
        return replacement_cvar

    @cython.ccall
    def _reuse_one_global_cvar_8616(
        self,
        variables_in_use: object,
        access: RealModeLinearGlobalAddress8616,
        variable: StructuredAstValue,
        cvar: StructuredAstValue,
        addr: cython.longlong,
        name: object,
        scalar_width: cython.longlong,
        target_type: StructuredAstValue,
    ) -> StructuredAstValue:
        """Return a reusable cvar for one registry entry, or None."""
        if isinstance(variable, SimMemoryVariable) and operator.eq(getattr(variable, "addr", None), addr):
            existing_size = variable.size
            if _cvar_has_array_type_8616(cvar) or (isinstance(existing_size, int) and existing_size > 2):
                return None
            if operator.ne(variable.size, scalar_width):
                variable.size = scalar_width
            if getattr(cvar, "variable_type", None) is None:
                cvar.variable_type = target_type
            return cvar
        if isinstance(variable, SimVariable) and operator.eq(getattr(variable, "name", None), name):
            if _cvar_has_array_type_8616(cvar):
                return None
            if getattr(cvar, "variable_type", None) is None:
                cvar.variable_type = target_type
            return cvar
        if (
            isinstance(variable, SimStackVariable)
            and operator.eq(machine_bp_offset_for_stack_variable_8616(self.codegen, variable), access.displacement)
        ):
            return self._rebind_stack_entry_to_global_8616(
                variables_in_use, variable, cvar, addr, name, scalar_width, target_type
            )
        return None

    @cython.ccall
    def _reuse_global_cvar_8616(
        self,
        variables_in_use: object,
        access: RealModeLinearGlobalAddress8616,
        addr: cython.longlong,
        name: object,
        scalar_width: cython.longlong,
        target_type: StructuredAstValue,
    ) -> StructuredAstValue:
        """Reuse or rebind an existing cvar covering the global displacement."""
        reused: object
        cvar: object
        variable: object
        for variable, cvar in tuple(variables_in_use.items()):
            reused = self._reuse_one_global_cvar_8616(
                variables_in_use, access, variable, cvar, addr, name, scalar_width, target_type
            )
            if reused is not None:
                return reused
        return None

    @cython.ccall
    def global_cvar_8616(self, access: RealModeLinearGlobalAddress8616) -> StructuredAstValue:
        """Return a reused or fresh global memory cvar for the access displacement."""
        reused: object
        unified: object
        variables_in_use: object
        addr = access.displacement & 0xFFFF
        name = f"g_{addr:04X}"
        scalar_width = min(access.width or 1, 2)
        target_type = _type_for_access_width_8616(scalar_width)
        variables_in_use = getattr(self.codegen.cfunc, "variables_in_use", None)
        if isinstance(variables_in_use, dict):
            reused = self._reuse_global_cvar_8616(
                variables_in_use, access, addr, name, scalar_width, target_type
            )
            if reused is not None:
                return reused
        variable = SimMemoryVariable(
            addr, scalar_width, name=f"mem_{addr:04X}", region=getattr(self.codegen.cfunc, "addr", None)
        )
        cvar = structured_c.CVariable(variable, variable_type=target_type, codegen=self.codegen)
        if isinstance(variables_in_use, dict):
            variables_in_use[variable] = cvar
        unified = getattr(self.codegen.cfunc, "unified_local_vars", None)
        if isinstance(unified, dict):
            unified[variable] = {(cvar, getattr(cvar, "variable_type", None))}
        return cvar
    @cython.ccall
    def global_expr_8616(self, access: RealModeLinearGlobalAddress8616) -> StructuredAstValue:
        """Build the global dereference expression, including residual index terms."""
        sign: object
        term: object
        if not access.residual_terms:
            return self.global_cvar_8616(access)
        target_type = _type_for_access_width_8616(access.width)
        ptr_type = SimTypePointer(target_type).with_arch(self.project.arch)
        rebuilt = structured_c.CUnaryOp(
            "Reference",
            self.global_cvar_8616(access),
            codegen=self.codegen,
        )
        for sign, term in access.residual_terms:
            rebuilt = structured_c.CBinaryOp(
                "Add" if sign == 1 else "Sub",
                rebuilt,
                term,
                codegen=self.codegen,
            )
        return structured_c.CUnaryOp(
            "Dereference",
            structured_c.CTypeCast(ptr_type, ptr_type, rebuilt, codegen=self.codegen),
            codegen=self.codegen,
        )
    @cython.ccall
    def transform(self, node: StructuredAstValue) -> StructuredAstValue:
        """Lower a stable DS/ES linear dereference to a global; node when refused."""
        access: object
        access = match_stable_ds_es_linear_global_access_8616(node, self.project, self.codegen)
        if access is not None:
            if not may_lower_codegen_access_to_entry_ds_object_8616(
                self.codegen,
                node,
                segment_register=access.segment_name,
                offset=access.displacement,
                width=access.width,
            ):
                return node
            self.changed = True
            _record_real_mode_global_lowering_evidence_8616(self.codegen, self.project, access)
            return self.global_expr_8616(access)
        return node
    @cython.ccall
    def replace_children(self, root_node: StructuredAstValue) -> cython.bint:
        """Walk the structured tree applying the transform; True when any node changed."""
        return _replace_children_walk_8616(root_node, self.seen, self.transform)


@cython.ccall
def lower_stable_ds_es_linear_global_dereferences_8616(
    codegen: StructuredAstValue, project: StructuredAstValue | None = None
) -> cython.bint:
    """Replace stable DS/ES real-mode linear dereferences with global variable references."""
    previous_active_bias: object
    root: object
    if project is None:
        project = getattr(codegen, "project", None)
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if project is None or root is None:
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                "[direct-stack-update] unavailable project=%s root=%s",
                project is not None,
                root is not None,
            )
        return False



    run = _DsEsGlobalDerefRun8616(codegen=codegen, project=project)
    had_active_bias = hasattr(codegen, "_inertia_active_stack_base_bp_bias_8616")
    previous_active_bias = getattr(codegen, "_inertia_active_stack_base_bp_bias_8616", None)
    pass_stack_base_bias = _infer_stack_base_bp_bias_8616(codegen)
    if isinstance(pass_stack_base_bias, int):
        codegen._inertia_active_stack_base_bp_bias_8616 = pass_stack_base_bias
    try:
        if run.replace_children(root):
            run.changed = True
    finally:
        if had_active_bias:
            codegen._inertia_active_stack_base_bp_bias_8616 = previous_active_bias
        else:
            with contextlib.suppress(Exception):
                delattr(codegen, "_inertia_active_stack_base_bp_bias_8616")
    if materialize_proven_control_stack_escape_8616(codegen, project):
        run.changed = True
    if prune_callee_saved_stack_spills_8616(codegen, project):
        run.changed = True
    if _materialize_return_register_assignments_8616(codegen, project):
        run.changed = True
    return run.changed


@cython.dataclasses.dataclass
class _DsEsGlobalAddrRun8616:
    """One DS/ES-linear global address lowering walk over a structured tree."""

    codegen: StructuredAstValue
    project: StructuredAstValue
    changed: cython.bint = False
    seen: object = field(default_factory=set)

    @cython.ccall
    def global_address_cvar_8616(self, displacement: cython.longlong) -> StructuredAstValue:
        """Return a reused or fresh byte global cvar for the displacement."""
        unified: object
        variables_in_use: object
        cvar: object
        variable: object
        addr = displacement & 0xFFFF
        name = f"g_{addr:04X}"
        target_type = SimTypeChar(False)
        variables_in_use = getattr(self.codegen.cfunc, "variables_in_use", None)
        if isinstance(variables_in_use, dict):
            for variable, cvar in tuple(variables_in_use.items()):
                if (
                    isinstance(variable, SimMemoryVariable)
                    and operator.eq(getattr(variable, "addr", None), addr)
                    and getattr(variable, "size", None) == 1
                ):
                    if getattr(cvar, "variable_type", None) is None:
                        cvar.variable_type = target_type
                    return cvar
                if (
                    isinstance(variable, SimVariable)
                    and operator.eq(getattr(variable, "name", None), name)
                    and getattr(variable, "size", None) == 1
                ):
                    if getattr(cvar, "variable_type", None) is None:
                        cvar.variable_type = target_type
                    return cvar
        variable = SimMemoryVariable(addr, 1, name=name, region=getattr(self.codegen.cfunc, "addr", None))
        cvar = structured_c.CVariable(variable, variable_type=target_type, codegen=self.codegen)
        if isinstance(variables_in_use, dict):
            variables_in_use[variable] = cvar
        unified = getattr(self.codegen.cfunc, "unified_local_vars", None)
        if isinstance(unified, dict):
            unified[variable] = {(cvar, getattr(cvar, "variable_type", None))}
        return cvar

    @cython.ccall
    def reference_expr_8616(self, displacement: cython.longlong) -> StructuredAstValue:
        """Build a Reference expression over the displacement's global cvar."""
        base_cvar = self.global_address_cvar_8616(displacement)
        return structured_c.CUnaryOp(
            "Reference",
            base_cvar,
            codegen=self.codegen,
        )

    @cython.ccall
    def transform(self, node: StructuredAstValue) -> StructuredAstValue:
        """Lower a stable DS/ES linear address to a typed global reference; node when refused."""
        access: object
        sign: object
        term: object
        access = match_stable_ds_es_linear_global_address_8616(node, self.project, self.codegen)
        if access is None:
            return node
        if not may_lower_codegen_address_to_entry_ds_object_8616(
            self.codegen,
            node,
            segment_register=access.segment_name,
        ):
            return node
        base_expr = self.reference_expr_8616(access.displacement)
        rebuilt = base_expr
        for sign, term in access.residual_terms:
            rebuilt = structured_c.CBinaryOp(
                "Add" if sign == 1 else "Sub",
                rebuilt,
                term,
                codegen=self.codegen,
            )
        ptr_type = SimTypePointer(SimTypeChar(False)).with_arch(self.project.arch)
        self.changed = True
        return structured_c.CTypeCast(ptr_type, ptr_type, rebuilt, codegen=self.codegen)
    @cython.ccall
    def replace_children(self, root_node: StructuredAstValue) -> cython.bint:
        """Walk the structured tree applying the transform; True when any node changed."""
        return _replace_children_walk_8616(root_node, self.seen, self.transform)


@cython.ccall
def lower_stable_ds_es_linear_global_addresses_8616(
    codegen: StructuredCodegenValue, project: AngrProjectValue = None
) -> cython.bint:
    """Replace stable DS/ES address-valued expressions with data-space object references."""
    root: object
    if project is None:
        project = getattr(codegen, "project", None)
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if project is None or root is None:
        return False

    run = _DsEsGlobalAddrRun8616(codegen=codegen, project=project)
    new_root = run.transform(root)
    if new_root is not root:
        codegen.cfunc.statements = new_root
        root = new_root
        run.changed = True
    if run.replace_children(root):
        run.changed = True
    if _materialize_return_register_assignments_8616(codegen, project):
        run.changed = True
    return run.changed
