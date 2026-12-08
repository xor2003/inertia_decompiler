# cython: language_level=3, infer_types=True
"""Run that lowers stable SS-linear stack dereferences.

Layer: Types/Lowering.
Responsibility: drive the SS-linear stack dereference lowering run and publish its entry point.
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
import sys
from dataclasses import field
from typing import Any, cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c

from inertia.alias.stack_memory_ssa_contracts import StackMemoryAliasFactKind8616, StackMemorySSAAliasArtifact8616
from inertia.lowering.c_ast_utils import _structured_codegen_node_8616
from inertia.pipeline.contracts import SemanticLaneState

from .instruction_bp_stack_access import (
    InstructionBpStackAccessEvidence8616,
    InstructionBpStackAccessIndex8616,
    ensure_instruction_bp_stack_access_index_8616,
    select_instruction_bp_stack_access_8616,
)
from .real_mode_linear_contracts import RealModeLinearStackAccess8616, StructuredAstValue, log
from .real_mode_linear_expressions import _strip_casts_8616
from .real_mode_linear_low_half import _call_name_from_expr_8616
from .real_mode_linear_matchers import match_stable_ss_linear_stack_access_8616
from .real_mode_linear_mov_exprs import stack_cvar_for_stable_ss_linear_access_8616
from .real_mode_linear_mov_run import (
    _match_indexed_bp_stack_address_8616,
    _match_indexed_bp_stack_pointer_8616,
    _materialize_indexed_bp_stack_address_8616,
    _materialize_indexed_bp_stack_pointer_8616,
)
from .real_mode_linear_stack_cvars import _apply_annotation_names_to_existing_stack_cvars_8616
from .real_mode_linear_stack_offsets import _has_stack_storage_evidence_for_displacement_8616
from .segment_access_policy import instruction_addrs_from_node_8616
from .stack_address_coordinates import record_native_stack_anchor_reference_8616
from .stack_frame_projection import entry_sp_offset_for_machine_bp_range_8616
from .stack_value_projection import StackValueOwnerHint8616
from .stack_word_load_materialization import materialize_stack_word_load_recompositions_8616


@cython.dataclasses.dataclass
class _SSLinearLowerRun8616:
    """One SS-linear stack-dereference lowering pass over a structured tree.

    Carries the instruction-access index cache, the evidence lane, and the
    candidate/materialized/refused counters shared by the transform walkers.
    """

    codegen: StructuredAstValue
    project: StructuredAstValue
    instruction_bp_access_lane: SemanticLaneState
    instruction_bp_access_index: InstructionBpStackAccessIndex8616 | None = None
    changed: cython.bint = False
    candidate_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    refused_count: cython.longlong = 0
    node_count_cell: cython.longlong = 0
    seen: object = field(default_factory=set)


    @cython.ccall
    def _instruction_bp_stack_access_8616(self, 
        node: StructuredAstValue,
        shaped_access: RealModeLinearStackAccess8616,
        *, require_lvalue: cython.bint,
    ) -> object:
        """Bind one SS-shaped access to its exact direct BP instruction operand."""
        access_index: object
        exact: object
        source_addrs = instruction_addrs_from_node_8616(node)
        if not source_addrs:
            return None
        access_index = self._bp_access_index_8616()
        if access_index is None:
            return None
        exact = select_instruction_bp_stack_access_8616(
            access_index,
            source_addrs,
            displacement=shaped_access.displacement,
            size=shaped_access.width if isinstance(shaped_access.width, int) else 0,
            kind=StackMemoryAliasFactKind8616.STORE if require_lvalue else StackMemoryAliasFactKind8616.LOAD,
        )
        if exact is None:
            return None
        shaped_width = shaped_access.width if isinstance(shaped_access.width, int) else 0
        owner_hint = self._logical_owner_hint_8616(source_addrs, shaped_access, shaped_width, exact)
        exact = self._projected_exact_access_8616(source_addrs, shaped_access, shaped_width, exact)
        if exact is None:
            return None
        self.instruction_bp_access_lane.raw += 1
        self.instruction_bp_access_lane.normalized += 1
        size = exact.size
        width = shaped_access.width if isinstance(shaped_access.width, int) and shaped_access.width > 0 else size
        logical_same_base_owner = bool(
            exact.evidence is InstructionBpStackAccessEvidence8616.LOGICAL_ACCESS
            and size > width > 0
        )
        if size > 0 and width > 0 and size != width and not logical_same_base_owner:
            return None
        self.instruction_bp_access_lane.classified += 1
        return exact, owner_hint

    @cython.ccall
    def _bp_access_index_8616(self) -> StructuredAstValue | None:
        """Lazily build the instruction-level BP access index, or None."""
        if self.instruction_bp_access_index is None:
            try:
                source_alias = self.codegen._inertia_stack_memory_ssa_alias_artifact
            except AttributeError:
                return None
            if not isinstance(source_alias, StackMemorySSAAliasArtifact8616):
                return None
            self.instruction_bp_access_index = ensure_instruction_bp_stack_access_index_8616(
                self.codegen,
                source_alias,
            )
        return self.instruction_bp_access_index

    @cython.ccall
    def _logical_owner_hint_8616(
        self,
        source_addrs: StructuredAstValue,
        shaped_access: RealModeLinearStackAccess8616,
        shaped_width: cython.longlong,
        exact: StructuredAstValue,
    ) -> StackValueOwnerHint8616 | None:
        """Derive the owner-range hint from logical-access candidates."""
        assert self.instruction_bp_access_index is not None
        logical_owner_ranges = {
            StackValueOwnerHint8616(candidate.displacement, candidate.size)
            for source_addr in iter(source_addrs)
            for candidate in builtins.iter(self.instruction_bp_access_index.by_instruction_addr.get(
                source_addr,
                (),
            ))
            if candidate.evidence
            is InstructionBpStackAccessEvidence8616.LOGICAL_ACCESS
            and candidate.kind is exact.kind
            and candidate.displacement <= shaped_access.displacement
            and candidate.displacement + candidate.size
            >= shaped_access.displacement + shaped_width
        }
        if len(logical_owner_ranges) == 1:
            return next(iter(logical_owner_ranges))
        if exact.evidence is InstructionBpStackAccessEvidence8616.LOGICAL_ACCESS:
            return StackValueOwnerHint8616(exact.displacement, exact.size)
        return None

    @cython.ccall
    def _projected_exact_access_8616(
        self,
        source_addrs: StructuredAstValue,
        shaped_access: RealModeLinearStackAccess8616,
        shaped_width: cython.longlong,
        exact: StructuredAstValue,
    ) -> StructuredAstValue | None:
        """Refine a logical access to the projected execution slice, or None to refuse."""
        assert self.instruction_bp_access_index is not None
        if not (
            exact.evidence is InstructionBpStackAccessEvidence8616.LOGICAL_ACCESS
            and operator.ne(exact.displacement, shaped_access.displacement)
            and shaped_width > 0
        ):
            return exact
        entry_sp_offset = entry_sp_offset_for_machine_bp_range_8616(
            self.codegen,
            exact.displacement,
            exact.size,
        )
        relative_offset = (
            shaped_access.displacement - entry_sp_offset
            if isinstance(entry_sp_offset, int)
            else -1
        )
        projected_displacement = exact.displacement + relative_offset
        if not 0 <= relative_offset <= exact.size - shaped_width:
            return None
        if not relative_offset:
            return exact
        projected = {
            candidate
            for source_addr in iter(source_addrs)
            for candidate in builtins.iter(self.instruction_bp_access_index.by_instruction_addr.get(
                source_addr,
                (),
            ))
            if candidate.evidence
            is InstructionBpStackAccessEvidence8616.EXECUTION_SLICE
            and operator.eq(candidate.displacement, projected_displacement)
            and operator.eq(candidate.size, shaped_width)
            and candidate.kind is exact.kind
        }
        if len(projected) != 1:
            return None
        return next(iter(projected))

    @cython.ccall
    def transform(self, node: StructuredAstValue, *, require_lvalue: cython.bint = False) -> StructuredAstValue:
        """Materialize proven SS accesses without substituting read projections for writes."""
        out: object
        stripped_node = _strip_casts_8616(node)
        if isinstance(stripped_node, structured_c.CFunctionCall):
            self._transform_call_args_8616(stripped_node)
        if not (
            (isinstance(stripped_node, structured_c.CUnaryOp) and stripped_node.op == "Dereference")
            or isinstance(stripped_node, structured_c.CFunctionCall)
        ):
            return node
        self.candidate_count += 1
        if isinstance(stripped_node, structured_c.CUnaryOp) and stripped_node.op == "Dereference":
            out = self._transform_deref_8616(node, stripped_node, require_lvalue=require_lvalue)
            if out is not None:
                return out
        elif isinstance(stripped_node, structured_c.CFunctionCall):
            out = self._transform_indexed_pointer_8616(stripped_node)
            if out is not None:
                return out
        self.refused_count += 1
        return node

    @cython.ccall
    def _transform_call_args_8616(self, stripped_node: StructuredAstValue) -> None:
        """Rewrite non-pointer intrinsic call arguments in place."""
        arg: object
        index: object
        if isinstance(stripped_node, structured_c.CFunctionCall):
            call_name = _call_name_from_expr_8616(stripped_node)
            if call_name not in {"SEG_PTR", "MK_FP"}:
                args = stripped_node.args
                if isinstance(args, list):
                    for index, arg in enumerate(tuple(args)):
                        replacement = self.transform(arg)
                        if replacement is not arg:
                            args[index] = replacement
                            self.changed = True
                elif isinstance(args, tuple):
                    new_args = []
                    args_changed = False
                    for arg in args:
                        replacement = self.transform(arg)
                        if replacement is not arg:
                            args_changed = True
                        new_args.append(replacement)
                    if args_changed:
                        stripped_node.args = tuple(new_args)
                        self.changed = True

    @cython.ccall
    def _transform_deref_8616(
        self,
        node: StructuredAstValue,
        stripped_node: StructuredAstValue,
        *,
        require_lvalue: cython.bint,
    ) -> StructuredAstValue | None:
        """Materialize a proven ``Dereference`` SS access; ``None`` means fall through."""
        access: object
        cvar: object
        instruction_access: object
        instruction_selection: object
        materialized: object
        access = match_stable_ss_linear_stack_access_8616(stripped_node, self.project, self.codegen)
        if access is not None:
            if not _has_stack_storage_evidence_for_displacement_8616(
                self.codegen,
                access.displacement,
                access.width,
            ):
                materialized = self._materialize_indexed_deref_8616(stripped_node)
                if materialized is not None:
                    return materialized
            instruction_selection = self._instruction_bp_stack_access_8616(
                stripped_node,
                access,
                require_lvalue=require_lvalue,
            )
            instruction_access = (
                instruction_selection[0]
                if instruction_selection is not None
                else None
            )
            owner_hint = (
                instruction_selection[1]
                if instruction_selection is not None
                else None
            )
            if instruction_access is not None:
                access = RealModeLinearStackAccess8616(
                    displacement=instruction_access.displacement,
                    width=instruction_access.size,
                )
            cvar = stack_cvar_for_stable_ss_linear_access_8616(
                self.codegen,
                access,
                instruction_access=instruction_access,
                owner_hint=owner_hint,
                require_lvalue=require_lvalue,
            )
            if cvar is None:
                if instruction_access is not None:
                    self.instruction_bp_access_lane.failures += 1
                self.refused_count += 1
                return node
            if instruction_access is not None:
                self.instruction_bp_access_lane.materialized += 1
            self.changed = True
            self.materialized_count += 1
            return cvar
        return self._materialize_indexed_deref_8616(stripped_node)

    @cython.ccall
    def _materialize_indexed_deref_8616(self, stripped_node: StructuredAstValue) -> StructuredAstValue | None:
        """Materialize a proven indexed BP stack address; ``None`` means fall through."""
        indexed_access: object
        materialized: object
        indexed_access = _match_indexed_bp_stack_address_8616(self.project, self.codegen, stripped_node)
        if indexed_access is None:
            return None
        materialized = _materialize_indexed_bp_stack_address_8616(self.project, self.codegen, indexed_access)
        if materialized is None:
            return None
        self.changed = True
        self.materialized_count += 1
        return materialized

    @cython.ccall
    def _transform_indexed_pointer_8616(self, stripped_node: StructuredAstValue) -> StructuredAstValue | None:
        """Materialize a proven indexed BP stack pointer call; ``None`` means fall through."""
        indexed_pointer: object
        materialized: object
        indexed_pointer = _match_indexed_bp_stack_pointer_8616(self.project, self.codegen, stripped_node)
        if indexed_pointer is not None:
            materialized = _materialize_indexed_bp_stack_pointer_8616(self.project, self.codegen, indexed_pointer)
            if materialized is not None:
                self.changed = True
                self.materialized_count += 1
                return materialized
        return None


    @cython.ccall
    def replace_children(self, node: StructuredAstValue) -> cython.bint:
        """Visit expression-bearing fields, including loads returned directly."""
        attr: object
        if not _structured_codegen_node_8616(node):
            return False
        self.node_count_cell += 1
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE") and self.node_count_cell % 500 == 0:
            print(f"[lower_ss_linear] tree walk: {self.node_count_cell} nodes", file=sys.stderr, flush=True)
        if id(node) in self.seen:
            return False
        self.seen.add(id(node))
        if isinstance(node, structured_c.CUnaryOp) and node.op == "Reference":
            # An anchor this walk meets outside a matched address still fixes its
            # variable's entry-SP origin before any variable-keyed reuse reads it.
            record_native_stack_anchor_reference_8616(self.codegen, node)
        local_changed = False
        for attr in (
            "statements", "lhs", "rhs", "operand", "variable", "index", "expr", "stmts",
            "init", "initializer", "condition", "cond", "iftrue", "iffalse", "iteration",
            "iterator", "body", "else_node", "retval", "switch", "cases", "default",
        ):
            if self._replace_named_child_8616(node, attr):
                local_changed = True
        if self._replace_condition_pairs_8616(node):
            local_changed = True
        return local_changed

    @cython.ccall
    def _replace_named_child_8616(self, node: StructuredAstValue, attr: object) -> cython.bint:
        """Transform one named child field (dict, sequence, or scalar)."""
        value: object
        if not hasattr(node, attr):
            return False
        value = getattr(node, attr)
        if isinstance(value, dict):
            return self._replace_dict_children_8616(value)
        if isinstance(value, (list, tuple)):
            return self._replace_seq_children_8616(node, attr, value)
        return value is not None and self._replace_scalar_child_8616(node, attr, value)

    @cython.ccall
    def _replace_dict_children_8616(self, value: object) -> cython.bint:
        """Transform each dict-valued child in place."""
        item: object
        key: object
        local_changed = False
        for key, item in tuple(value.items()):
            replacement = self.transform(item)
            if replacement is not item:
                value[key] = replacement
                local_changed = True
            if self.replace_children(value[key]):
                local_changed = True
        return local_changed

    @cython.ccall
    def _replace_seq_children_8616(self, node: StructuredAstValue, attr: object, value: StructuredAstValue) -> cython.bint:
        """Transform list/tuple-valued children, writing back tuples."""
        index: object
        item: object
        local_changed = False
        if isinstance(value, list):
            for index, item in enumerate(tuple(value)):
                replacement = self.transform(item)
                if replacement is not item:
                    value[index] = replacement
                    local_changed = True
                if self.replace_children(value[index]):
                    local_changed = True
        elif isinstance(value, tuple):
            new_items = []
            tuple_changed = False
            for item in value:
                replacement = self.transform(item)
                if replacement is not item:
                    tuple_changed = True
                if self.replace_children(replacement):
                    tuple_changed = True
                new_items.append(replacement)
            if tuple_changed:
                setattr(node, attr, tuple(new_items))
                local_changed = True
        return local_changed

    @cython.ccall
    def _replace_scalar_child_8616(self, node: StructuredAstValue, attr: object, value: StructuredAstValue) -> cython.bint:
        """Transform a scalar child field and recurse into it."""
        replacement = self.transform(
            value, require_lvalue=isinstance(node, structured_c.CAssignment) and attr == "lhs",
        )
        local_changed = False
        if replacement is not value:
            setattr(node, attr, replacement)
            local_changed = True
            value = replacement
        if self.replace_children(value):
            local_changed = True
        return local_changed

    @cython.ccall
    def _replace_condition_pairs_8616(self, node: StructuredAstValue) -> cython.bint:
        """Transform structured condition/body pairs on the node."""
        condition_and_nodes: object
        body: object
        cond: object
        local_changed = False
        condition_and_nodes = getattr(node, "condition_and_nodes", None)
        if condition_and_nodes:
            new_pairs = []
            pair_changed = False
            for cond, body in condition_and_nodes:
                new_cond = (
                    self.transform(cond)
                    if _structured_codegen_node_8616(cond)
                    else cond
                )
                new_body = (
                    self.transform(body)
                    if _structured_codegen_node_8616(body)
                    else body
                )
                if new_cond is not cond:
                    pair_changed = True
                    local_changed = True
                if new_body is not body:
                    pair_changed = True
                    local_changed = True
                if self.replace_children(new_cond):
                    local_changed = True
                if self.replace_children(new_body):
                    local_changed = True
                new_pairs.append((new_cond, new_body))
            if pair_changed:
                cast(Any, node).condition_and_nodes = new_pairs
        return local_changed


    @cython.ccall
    def _publish_counters_8616(self) -> None:
        """Publish pass counters to the codegen surface and debug stats."""
        debug_stats: object
        codegen = self.codegen
        codegen._inertia_ss_linear_candidate_count = (
            int(getattr(codegen, "_inertia_ss_linear_candidate_count", 0) or 0) + self.candidate_count
        )
        codegen._inertia_ss_linear_materialized_count = (
            int(getattr(codegen, "_inertia_ss_linear_materialized_count", 0) or 0) + self.materialized_count
        )
        codegen._inertia_ss_linear_refused_count = (
            int(getattr(codegen, "_inertia_ss_linear_refused_count", 0) or 0) + self.refused_count
        )
        debug_stats = getattr(codegen, "_inertia_stack_lowering_debug", None)
        if isinstance(debug_stats, dict):
            debug_stats["ss_linear_candidates"] = int(debug_stats.get("ss_linear_candidates", 0) or 0) + self.candidate_count
            debug_stats["ss_linear_materialized"] = (
                int(debug_stats.get("ss_linear_materialized", 0) or 0) + self.materialized_count
            )
            debug_stats["ss_linear_refused"] = int(debug_stats.get("ss_linear_refused", 0) or 0) + self.refused_count
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                "[ss-linear-lowering] function=%#x candidates=%d materialized=%d refused=%d changed=%s",
                getattr(getattr(codegen, "cfunc", None), "addr", -1) or -1,
                self.candidate_count,
                self.materialized_count,
                self.refused_count,
                self.changed,
            )


@cython.ccall
def lower_stable_ss_linear_stack_dereferences_8616(
    codegen: StructuredAstValue,
    project: StructuredAstValue | None = None,
    function: StructuredAstValue | None = None,
) -> cython.bint:
    """Replace stable SS real-mode linear dereferences with stack variables."""
    root: object
    if project is None:
        project = getattr(codegen, "project", None)
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if project is None or root is None:
        return False

    codegen._inertia_assignment_maps = None
    codegen._inertia_stack_offset_cache = None

    word_load_result = materialize_stack_word_load_recompositions_8616(
        codegen,
        root,
    )
    if word_load_result.root is not root:
        codegen.cfunc.statements = word_load_result.root
        root = word_load_result.root
    instruction_bp_access_lane = SemanticLaneState(name="instruction_bp_stack_access")
    codegen._inertia_instruction_bp_stack_access_lane_8616 = instruction_bp_access_lane

    run = _SSLinearLowerRun8616(
        codegen=codegen,
        project=project,
        instruction_bp_access_lane=instruction_bp_access_lane,
        changed=bool(word_load_result.changed),
    )
    if run.replace_children(root):
        run.changed = True
    if _apply_annotation_names_to_existing_stack_cvars_8616(codegen):
        run.changed = True
    run._publish_counters_8616()
    instruction_bp_access_lane.assert_closed_loop(layer="lowering")
    return run.changed
