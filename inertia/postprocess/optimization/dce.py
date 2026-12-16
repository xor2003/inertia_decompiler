# cython: language_level=3, infer_types=True
"""Layer: Rewrite/Postprocess cleanup.

Responsibility: perform conservative dead-code elimination only after liveness evidence is available.
Consumes already-proven IR, alias, widening, typed, and structuring facts.
Do not recover new semantics, storage identity, types, call signatures, control flow, or facts from rendered text, COD, source, or CLI/reporting evidence here.

Conservative dead-code elimination.
Only removes plain local/temp assignments proven unread by backward liveness.
After that fixpoint, strong liveness removes the pure register carriers that no
retained statement reads (the dead packed-FLAGS chains the ladder keeps as
observable register writes); the fixpoint then runs again for their feeders.
Unknown cases are refused and preserved.
"""

from __future__ import annotations

import builtins
import contextlib
import os
import sys
import typing
from collections.abc import Callable, Iterable, Iterator

import cython
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CConstant,
    CExpressionStatement,
    CFakeVariable,
    CForLoop,
    CFunctionCall,
    CIndexedVariable,
    CStatements,
    CStructField,
    CTypeCast,
    CUnaryOp,
    CVariable,
    CVariableField,
)
from angr.sim_type import SimStruct
from angr.sim_variable import (
    SimMemoryVariable,
    SimRegisterVariable,
    SimStackVariable,
    SimTemporaryVariable,
    SimVariable,
)

from inertia.lowering.c_ast_utils import _iter_c_node_children_8616, _structured_slot_names_8616
from inertia.lowering.outgoing_stack_store_coordinates import REGISTER_SAVE_BYTE_TAG_8616
from inertia.lowering.stack_variable_coordinates import machine_bp_offset_for_stack_variable_8616
from inertia.postprocess.decompiler_postprocess_utils import _iter_c_nodes_deep_8616, _same_c_expression_8616

from .dce_local_array_reads import is_pure_local_array_read_8616
from .dce_noop_conditionals import (
    DceNoopConditionalPruneStats8616,
    prune_explicit_empty_if_else_after_dce_8616,
)
from .dce_purity import PURE_LOCAL_BINARY_OPS_8616, PURE_LOCAL_UNARY_OPS_8616
from .dce_strong_liveness import DceStrongLivenessStats8616, prune_dead_register_carriers_8616
from .dce_value_identity import assignment_reads_destination_8616, same_local_value_expression_8616
from .dce_walk import (
    DceValuePurity8616,
    _DceWalkContext8616,
    _dynamic_dce_getattr_8616,
    _dynamic_dce_setattr_8616,
    _walk_statements_8616,
)
from .local_declarations import prune_dce_proven_declarations_8616
from .local_liveness import has_architectural_register_storage_8616

__all__ = ["_dead_code_elimination_8616"]


class _DeadCodeEliminationRun8616:
    """State for the evidence-gated dead-assignment elimination pass (8616 contract)."""

    __slots__ = ('address', 'all_dirty_carrier_reads', 'assign_count', 'attr', 'attrs', 'block', 'block_count', 'block_reads', 'cfunc', 'cfunc_statements', 'changed', 'class_counts', 'cls_name', 'codegen', 'consumed_boolean_carrier_addrs', 'consumed_call_cleanup_carrier_addrs', 'count', 'counter', 'dbg_block', 'dbg_stmt', 'debug_optimization', 'defined_keys', 'direct_stack_move_evidence_pairs', 'direct_stack_update_evidence_pairs', 'dirty', 'dirty_attrs', 'dirty_carrier_reads', 'idx', 'lhs', 'lhs_counts', 'lhs_name', 'lhs_samples', 'loop_backedge_reads', 'name', 'noop_conditional_stats', 'noop_iteration', 'observable_reads', 'pass_changed', 'protected', 'pruned_decl_keys', 'pruned_decl_names', 'public', 'root', 'root_statements', 'stmt_count', 'top_classes', 'top_lhs', 'total_reads', 'walk_context')

    def __init__(
        self,
        codegen: object,
    ) -> None:
        self.codegen: typing.Any = codegen
        self.address: typing.Any = None
        self.all_dirty_carrier_reads: typing.Any = None
        self.assign_count: typing.Any = None
        self.attr: typing.Any = None
        self.attrs: typing.Any = None
        self.block: typing.Any = None
        self.block_count: typing.Any = None
        self.block_reads: typing.Any = None
        self.cfunc: typing.Any = None
        self.cfunc_statements: typing.Any = None
        self.changed: typing.Any = None
        self.class_counts: typing.Any = None
        self.cls_name: typing.Any = None
        self.consumed_boolean_carrier_addrs: typing.Any = None
        self.consumed_call_cleanup_carrier_addrs: typing.Any = None
        self.count: typing.Any = None
        self.counter: typing.Any = None
        self.dbg_block: typing.Any = None
        self.dbg_stmt: typing.Any = None
        self.debug_optimization: typing.Any = None
        self.defined_keys: typing.Any = None
        self.direct_stack_move_evidence_pairs: typing.Any = None
        self.direct_stack_update_evidence_pairs: typing.Any = None
        self.dirty: typing.Any = None
        self.dirty_attrs: typing.Any = None
        self.dirty_carrier_reads: typing.Any = None
        self.idx: typing.Any = None
        self.lhs: typing.Any = None
        self.lhs_counts: typing.Any = None
        self.lhs_name: typing.Any = None
        self.lhs_samples: typing.Any = None
        self.loop_backedge_reads: typing.Any = None
        self.name: typing.Any = None
        self.noop_conditional_stats: typing.Any = None
        self.noop_iteration: typing.Any = None
        self.observable_reads: typing.Any = None
        self.pass_changed: typing.Any = None
        self.protected: typing.Any = None
        self.pruned_decl_keys: typing.Any = None
        self.pruned_decl_names: typing.Any = None
        self.public: typing.Any = None
        self.root: typing.Any = None
        self.root_statements: typing.Any = None
        self.stmt_count: typing.Any = None
        self.top_classes: typing.Any = None
        self.top_lhs: typing.Any = None
        self.total_reads: typing.Any = None
        self.walk_context: typing.Any = None

    def run_8616(self) -> object:
        """Run each phase; the first done phase supplies the result."""
        done, result = self.run_8616_part0()
        if done:
            return result
        done, result = self.run_8616_part1()
        if done:
            return result
        done, result = self.run_8616_part2()
        if done:
            return result
        done, result = self.run_8616_part3()
        if done:
            return result
        done, result = self.run_8616_part4()
        if done:
            return result
        done, result = self.run_8616_part5()
        if done:
            return result
        return None

    def run_8616_part0(self) -> tuple[cython.bint, object]:
        """Set up per-run state snapshots before the elimination pass."""
        self.cfunc = _dynamic_dce_getattr_8616(self.codegen, "cfunc", None)
        if self.cfunc is None:
            return True, False
        self.root = _dynamic_dce_getattr_8616(self.cfunc, "statements", None)
        if self.root is None:
            self.root = self.cfunc
        if os.environ.get("INERTIA_DEBUG_OPTIMIZATION", "").strip().lower() in {"1", "true", "yes", "on"}:
            self.root_statements = _dynamic_dce_getattr_8616(self.root, "statements", None)
            self.cfunc_statements = _dynamic_dce_getattr_8616(self.cfunc, "statements", None)
            print(
                "[optimization] dce_root "
                f"cfunc={type(self.cfunc).__name__} "
                f"cfunc_statements={type(self.cfunc_statements).__name__ if self.cfunc_statements is not None else 'None'} "
                f"root={type(self.root).__name__} "
                f"root_len={len(self.root_statements) if isinstance(self.root_statements, list) else 'n/a'}",
                file=sys.stderr,
                flush=True,
            )

        for self.counter in (
            "dce_candidates",
            "dce_deleted",
            "dce_keep_live_use",
            "dce_keep_side_effect",
            "dce_keep_protected",
            "dce_keep_observable",
            "dce_keep_unknown",
            "dce_duplicate_assignment_candidates",
            "dce_duplicate_assignment_deleted",
            "dce_duplicate_assignment_refused",
            "dce_pure_expression_candidates",
            "dce_pure_expression_deleted",
            "dce_pure_expression_refused",
            "dce_dirty_value_candidates",
            "dce_dirty_value_deleted",
            "dce_dirty_value_refused",
            "dce_dead_memory_read_candidates",
            "dce_dead_memory_read_deleted",
            "dce_dead_memory_read_refused",
            "dce_arg_overwrite_artifact_candidates",
            "dce_arg_overwrite_artifact_deleted",
            "dce_arg_overwrite_artifact_refused",
            "dce_frame_anchor_candidates",
            "dce_frame_anchor_deleted",
            "dce_frame_anchor_refused",
            "dce_overwritten_local_candidates",
            "dce_overwritten_local_deleted",
            "dce_overwritten_local_refused",
            "dce_boolean_carrier_candidates",
            "dce_boolean_carrier_deleted",
            "dce_boolean_carrier_refused",
            "dce_call_cleanup_carrier_candidates",
            "dce_call_cleanup_carrier_deleted",
            "dce_call_cleanup_carrier_refused",
        ):
            if not isinstance(_dynamic_dce_getattr_8616(self.codegen, self.counter, None), int):
                _dynamic_dce_setattr_8616(self.codegen, self.counter, 0)
        return False, None

    def _bump_codegen_counter_8616(self, name: str, count: int = 1) -> None:
        """Add newly materialized evidence to a cumulative diagnostic counter."""
        # Dynamic codegen compatibility boundary.
        previous = int(_dynamic_dce_getattr_8616(self.codegen, name, 0))
        _dynamic_dce_setattr_8616(self.codegen, name, previous + count)

    def run_8616_part1(self) -> tuple[cython.bint, object]:
        """Initialize run counters and protected-key containers."""
        self.changed = False
        self.pruned_decl_keys = set()
        self.pruned_decl_names = set()
        return False, None

    def _safe_attr(self, node: object, attr: object, default: object | None = None) -> object | None:
        try:
            return typing.cast(object | None, _dynamic_dce_getattr_8616(node, attr, default))
        except (TypeError, ValueError):
            return default

    def _var_key(self, node: CVariable) -> tuple[str, int | str]:
        """Return a liveness key in the Alias-owned machine-BP coordinate."""
        var: object
        var = _dynamic_dce_getattr_8616(node, "variable", None)
        if var is None:
            return ("node", id(node))
        if isinstance(var, SimStackVariable) and _dynamic_dce_getattr_8616(var, "base", None) == "bp":
            offset = machine_bp_offset_for_stack_variable_8616(self.codegen, var)
            if isinstance(offset, int):
                return ("stack", int(offset))
        name = _dynamic_dce_getattr_8616(var, "name", None)
        if isinstance(name, str) and name:
            return ("name", name)
        node_name = _dynamic_dce_getattr_8616(node, "name", None)
        if isinstance(node_name, str) and node_name:
            return ("name", node_name)
        ident = _dynamic_dce_getattr_8616(var, "ident", None)
        if isinstance(ident, str) and ident:
            return ("ident", ident)
        return ("var", id(var))

    def _dirty_key(self, node: object) -> tuple[str, int | str] | None:
        if type(node).__name__ != "CDirtyExpression":
            return None
        dirty = self._safe_attr(node, "dirty", None)
        dirty_text = str(dirty)
        if dirty_text and " object at " not in dirty_text and not dirty_text.startswith("namespace("):
            return ("dirty_text", dirty_text)
        dirty_name = self._safe_attr(dirty, "name", None)
        if isinstance(dirty_name, str) and dirty_name:
            return ("dirty_name", dirty_name)
        dirty_varid = self._safe_attr(dirty, "varid", None)
        if isinstance(dirty_varid, (int, str)):
            return ("dirty_varid", dirty_varid)
        dirty_idx = self._safe_attr(dirty, "idx", None)
        if isinstance(dirty_idx, (int, str)):
            return ("dirty", dirty_idx)
        dirty_oident = self._safe_attr(dirty, "oident", None)
        if isinstance(dirty_oident, (int, str)):
            return ("dirty_oident", dirty_oident)
        expr_idx = self._safe_attr(node, "idx", None)
        if isinstance(expr_idx, (int, str)):
            return ("dirty_expr", expr_idx)
        return None

    def _dirty_has_storage_provenance_8616(self, node: object) -> cython.bint:
        attr: object
        if type(node).__name__ != "CDirtyExpression":
            return False
        dirty = self._safe_attr(node, "dirty", None)
        for attr in (
            "reg",
            "reg_offset",
            "stack_offset",
            "parameter_reg_offset",
            "parameter_stack_offset",
        ):
            value = self._safe_attr(dirty, attr, None)
            if isinstance(value, int):
                return True
        return False

    def _dirty_is_storage_free_temp_8616(self, node: object) -> cython.bint:
        return (
            type(node).__name__ == "CDirtyExpression"
            and bool(_dynamic_dce_getattr_8616(self.codegen, "_inertia_dce_allow_storage_free_dirty_8616", False))
            and not self._dirty_has_storage_provenance_8616(node)
        )

    def _dirty_is_storage_free_carrier_8616(self, node: object) -> cython.bint:
        return type(node).__name__ == "CDirtyExpression" and not self._dirty_has_storage_provenance_8616(node)

    def _dirty_temp_cleanup_mode_8616(self, node: object) -> cython.bint:
        return type(node).__name__ == "CDirtyExpression" and bool(
            # Dynamic codegen compatibility boundary.
            _dynamic_dce_getattr_8616(self.codegen, "_inertia_dce_allow_storage_free_dirty_8616", False)
        )

    def _node_key(self, node: object) -> tuple[str, int | str] | None:
        if isinstance(node, CVariable):
            return self._var_key(node)
        return self._dirty_key(node)

    def _iter_with_root(self, node: object) -> Iterator[object]:
        if node is not None:
            yield node
        yield from _iter_c_nodes_deep_8616(node)

    def _lhs_variable_8616(self, lhs: object) -> CVariable | None:
        child: object
        if isinstance(lhs, CVariable):
            return lhs
        for child in _iter_c_nodes_deep_8616(lhs):
            if isinstance(child, CVariable):
                return child
        variable = _dynamic_dce_getattr_8616(lhs, "variable", None)
        if isinstance(variable, SimVariable):
            try:
                return CVariable(variable, variable, None)
            except Exception:
                return None
        return None

    def _var_name(self, node: CVariable) -> str:
        var = _dynamic_dce_getattr_8616(node, "variable", None)
        name = _dynamic_dce_getattr_8616(var, "name", None)
        if isinstance(name, str) and name:
            return name
        node_name = _dynamic_dce_getattr_8616(node, "name", None)
        return node_name if isinstance(node_name, str) else ""

    def _is_observable_lvalue(self, lhs: object) -> cython.bint:
        """Return whether a write may be observable; unknown effects stay live."""
        if has_architectural_register_storage_8616(lhs):
            return True
        if isinstance(lhs, (CUnaryOp, CStructField, CBinaryOp, CIndexedVariable, CVariableField)):
            return True
        if isinstance(lhs, CFunctionCall):
            return True
        if isinstance(lhs, CVariable):
            var = _dynamic_dce_getattr_8616(lhs, "variable", None)
            if isinstance(var, SimStackVariable):
                return False
            if isinstance(var, SimMemoryVariable):
                return True
            region = _dynamic_dce_getattr_8616(var, "region", None)
            if isinstance(region, str) and region.lower() in {"global", "argument", "arg"}:
                return True
        return False

    def _rhs_has_side_effects(self, rhs: object) -> cython.bint:
        node: object
        if rhs is None:
            return False
        for node in _iter_c_nodes_deep_8616(rhs):
            if isinstance(node, CFunctionCall) and not self._is_pure_generated_helper_call_8616(node):
                return True
        return False

    def _call_name_8616(self, call: CFunctionCall) -> str | None:
        target = _dynamic_dce_getattr_8616(call, "callee_target", None)
        if isinstance(target, str) and target:
            return target
        target_name = _dynamic_dce_getattr_8616(target, "name", None)
        if isinstance(target_name, str) and target_name:
            return target_name
        callee = _dynamic_dce_getattr_8616(call, "callee", None)
        if isinstance(callee, str) and callee:
            return callee
        callee = _dynamic_dce_getattr_8616(call, "callee_func", None)
        if isinstance(callee, str) and callee:
            return callee
        name = _dynamic_dce_getattr_8616(callee, "name", None)
        return name if isinstance(name, str) and name else None

    def _is_pure_address_helper_call_8616(self, call: CFunctionCall) -> cython.bint:
        return self._call_name_8616(call) in {"MK_FP", "SEG_PTR"}

    def _is_pure_memory_read_helper_call_8616(self, call: CFunctionCall) -> cython.bint:
        return self._call_name_8616(call) in {"MEM_U8", "MEM_U16", "MEM_U32", "SEG_U8", "SEG_U16", "SEG_U32"}

    def _is_pure_generated_helper_call_8616(self, call: CFunctionCall) -> cython.bint:
        return self._is_pure_address_helper_call_8616(call) or self._is_pure_memory_read_helper_call_8616(call)

    def _standalone_expression_is_definitely_dead_8616(self, stmt: object) -> cython.bint:
        node: object
        if not isinstance(stmt, CUnaryOp) or _dynamic_dce_getattr_8616(stmt, "op", None) != "Dereference":
            return False

        saw_pure_address_helper = False
        for node in self._iter_with_root(stmt):
            if isinstance(node, CAssignment):
                return False
            if isinstance(node, CFunctionCall):
                if not self._is_pure_address_helper_call_8616(node):
                    return False
                saw_pure_address_helper = True
                continue
            if isinstance(node, CUnaryOp):
                op = _dynamic_dce_getattr_8616(node, "op", None)
                if node is stmt and op == "Dereference":
                    continue
                if op in {"Reference", "AddressOf", "Neg", "Not", "BitNot"}:
                    continue
                return False
            if isinstance(node, CBinaryOp) and _dynamic_dce_getattr_8616(node, "op", None) not in {
                "Add",
                "Sub",
                "Mul",
                "Mull",
                "Shl",
                "Shr",
                "And",
                "Or",
                "Xor",
            }:
                return False
        return saw_pure_address_helper

    def _standalone_expression_payload_8616(self, stmt: object) -> object:
        if isinstance(stmt, CExpressionStatement):
            return _dynamic_dce_getattr_8616(stmt, "expr", None)
        return stmt

    def _is_structured_or_control_statement_8616(self, stmt: object) -> cython.bint:
        attr: object
        if type(stmt).__name__ in {
            "CBreak",
            "CContinue",
            "CForLoop",
            "CGoto",
            "CIfBreak",
            "CIfElse",
            "CReturn",
            "CSwitchCase",
            "CWhileLoop",
        }:
            return True
        for attr in (
            "body",
            "condition",
            "condition_and_nodes",
            "cond",
            "default",
            "else_node",
            "iftrue",
            "iffalse",
            "ret_exprs",
            "retval",
            "statements",
            "true_node",
            "false_node",
        ):
            # Dynamic angr/codegen structured-C compatibility boundary.
            if _dynamic_dce_getattr_8616(stmt, attr, None) is not None:
                return True
        return False

    def _expr_is_discardable_dead_value_8616(self, expr: object) -> cython.bint:
        """True when evaluating expr has no observable effect if its value is unused."""
        node: object
        if expr is None:
            return False
        if (
            isinstance(expr, CVariableField)
            and self._expr_value_purity_8616(expr) is DceValuePurity8616.GLOBAL_MEMORY_READ
        ):
            return True
        saw_discardable_artifact = False
        for node in self._iter_with_root(expr):
            reject, artifact = self._discardable_dead_node_gate_8616(node)
            if reject:
                return False
            saw_discardable_artifact = saw_discardable_artifact or artifact
        return saw_discardable_artifact

    def _is_plain_local_lvalue_8616(self, lhs: object) -> cython.bint:
        """Exclude architectural effects lacking an owned dead-effect proof."""
        if not isinstance(lhs, CVariable) or has_architectural_register_storage_8616(lhs):
            return False
        return isinstance(lhs.variable, (SimStackVariable, SimTemporaryVariable))

    def _is_frame_anchor_stack_lvalue_8616(self, lhs: object) -> cython.bint:
        if not isinstance(lhs, CVariable):
            return False
        var = lhs.variable
        return isinstance(var, SimStackVariable) and var.base == "bp" and var.offset == 0

    def _expr_is_pure_local_value_8616(self, expr: object) -> cython.bint:
        """Require a typed local base for projections that contain memory-shaped nodes."""
        node: object
        if isinstance(expr, CVariableField) or (isinstance(expr, CUnaryOp) and expr.op == "Dereference"):
            return self._expr_value_purity_8616(expr) is DceValuePurity8616.LOCAL_VALUE
        if expr is None or self._rhs_has_side_effects(expr):
            return False
        for node in self._iter_with_root(expr):
            if self._pure_local_node_gate_8616(node):
                return False
        return True
    def _discardable_dead_node_gate_8616(self, node: object) -> tuple[bool, bool]:
        """Return (reject, discardable_artifact) for one scanned expression node."""
        if isinstance(node, CAssignment):
            return True, False
        if isinstance(node, CFunctionCall):
            if not self._is_pure_generated_helper_call_8616(node):
                return True, False
            return False, True
        if isinstance(node, CStructField):
            return True, False
        if isinstance(node, CFakeVariable):
            return True, False
        if type(node).__name__ == "CDirtyExpression":
            if not (
                self._dirty_is_storage_free_temp_8616(node)
                or bool(_dynamic_dce_getattr_8616(self.codegen, "_inertia_dce_allow_dirty_value_reads_8616", False))
            ):
                return True, False
            return False, True
        if isinstance(node, CTypeCast):
            return False, False
        if isinstance(node, CUnaryOp):
            return self._discardable_dead_unary_gate_8616(node)
        return bool(
            isinstance(node, CBinaryOp)
            and _dynamic_dce_getattr_8616(node, "op", None) not in PURE_LOCAL_BINARY_OPS_8616
        ), False

    def _discardable_dead_unary_gate_8616(self, node: object) -> tuple[cython.bint, cython.bint]:
        """Return (reject, discardable_artifact) for a unary scanned node."""
        if _dynamic_dce_getattr_8616(node, "op", None) in (
            PURE_LOCAL_UNARY_OPS_8616 | {"Dereference", "Reference", "AddressOf"}
        ):
            return False, _dynamic_dce_getattr_8616(node, "op", None) == "Dereference"
        return True, False


    def _pure_local_node_gate_8616(self, node: object) -> cython.bint:
        """Return True when one scanned node disqualifies pure-local value status."""
        if isinstance(node, CFunctionCall):
            return True
        if isinstance(node, CStructField):
            return True
        if isinstance(node, CFakeVariable):
            return True
        if type(node).__name__ == "CDirtyExpression":
            return not (
                self._dirty_is_storage_free_temp_8616(node)
                or bool(_dynamic_dce_getattr_8616(self.codegen, "_inertia_dce_allow_dirty_value_reads_8616", False))
            )
        if isinstance(node, CUnaryOp) and _dynamic_dce_getattr_8616(node, "op", None) in {
            "Dereference",
            "Reference",
            "AddressOf",
        }:
            return True
        if isinstance(node, CVariable):
            var = _dynamic_dce_getattr_8616(node, "variable", None)
            if isinstance(var, (SimStackVariable, SimRegisterVariable, SimTemporaryVariable)):
                return False
            return isinstance(var, SimMemoryVariable)
        return False


    def _merge_value_purity_8616(self, *items: DceValuePurity8616) -> DceValuePurity8616:
        if any(item is DceValuePurity8616.UNKNOWN for item in iter(items)):
            return DceValuePurity8616.UNKNOWN
        if any(item is DceValuePurity8616.GLOBAL_MEMORY_READ for item in iter(items)):
            return DceValuePurity8616.GLOBAL_MEMORY_READ
        return DceValuePurity8616.LOCAL_VALUE

    def _is_direct_memory_variable_8616(self, node: object) -> cython.bint:
        if not isinstance(node, CVariable):
            return False
        return isinstance(_dynamic_dce_getattr_8616(node, "variable", None), SimMemoryVariable)

    def _is_global_indexed_read_8616(self, node: object) -> cython.bint:
        if not isinstance(node, CIndexedVariable):
            return False
        base = _dynamic_dce_getattr_8616(node, "variable", None)
        if not self._is_direct_memory_variable_8616(base):
            return False
        index = _dynamic_dce_getattr_8616(node, "index", None)
        return self._expr_value_purity_8616(index) is DceValuePurity8616.LOCAL_VALUE

    def _address_expr_is_pure_global_read_address_8616(self, expr: object) -> cython.bint:
        if expr is None:
            return False
        if isinstance(expr, CTypeCast):
            return self._address_expr_is_pure_global_read_address_8616(_dynamic_dce_getattr_8616(expr, "expr", None))
        if isinstance(expr, CConstant):
            return True
        if isinstance(expr, CVariable):
            var = _dynamic_dce_getattr_8616(expr, "variable", None)
            return isinstance(var, (SimStackVariable, SimRegisterVariable))
        if isinstance(expr, CIndexedVariable):
            return self._is_global_indexed_read_8616(expr)
        if isinstance(expr, CFunctionCall):
            return self._is_pure_address_helper_call_8616(expr)
        if isinstance(expr, CUnaryOp):
            return self._global_read_address_unary_8616(expr)
        if isinstance(expr, CBinaryOp) and _dynamic_dce_getattr_8616(expr, "op", None) in {
            "Add",
            "Sub",
            "Mul", "Mull",
            "Shl",
            "Shr",
            "And",
            "Or",
            "Xor",
        }:
            return self._address_expr_is_pure_global_read_address_8616(
                _dynamic_dce_getattr_8616(expr, "lhs", None)
            ) and self._address_expr_is_pure_global_read_address_8616(_dynamic_dce_getattr_8616(expr, "rhs", None))
        return False

    def _global_read_address_unary_8616(self, expr: object) -> cython.bint:
        """Check whether a unary address expression keeps a proven global read."""
        op = _dynamic_dce_getattr_8616(expr, "op", None)
        operand = _dynamic_dce_getattr_8616(expr, "operand", None)
        if op in {"Reference", "AddressOf"}:
            return self._is_direct_memory_variable_8616(operand) or self._is_global_indexed_read_8616(operand)
        if op in {"Neg", "Not", "BitNot"}:
            return self._address_expr_is_pure_global_read_address_8616(operand)
        return False

    def _address_expr_has_global_read_anchor_8616(self, expr: object) -> cython.bint:
        if expr is None:
            return False
        if isinstance(expr, CTypeCast):
            return self._address_expr_has_global_read_anchor_8616(_dynamic_dce_getattr_8616(expr, "expr", None))
        if isinstance(expr, CIndexedVariable):
            return self._is_global_indexed_read_8616(expr)
        if isinstance(expr, CFunctionCall):
            return self._is_pure_address_helper_call_8616(expr)
        if isinstance(expr, CUnaryOp):
            op = _dynamic_dce_getattr_8616(expr, "op", None)
            operand = _dynamic_dce_getattr_8616(expr, "operand", None)
            if op in {"Reference", "AddressOf"}:
                return self._is_direct_memory_variable_8616(operand) or self._is_global_indexed_read_8616(operand)
            if op in {"Neg", "Not", "BitNot"}:
                return self._address_expr_has_global_read_anchor_8616(operand)
            return False
        if isinstance(expr, CBinaryOp):
            return self._address_expr_has_global_read_anchor_8616(
                _dynamic_dce_getattr_8616(expr, "lhs", None)
            ) or self._address_expr_has_global_read_anchor_8616(_dynamic_dce_getattr_8616(expr, "rhs", None))
        return False

    def _expr_value_purity_8616(self, 
        expr: object,
        visiting: set[int] | None = None,
    ) -> DceValuePurity8616:
        """Classify RHS purity, refusing cyclic C-AST expression graphs."""
        if expr is None or self._rhs_has_side_effects(expr):
            return DceValuePurity8616.UNKNOWN
        active = visiting if visiting is not None else set()
        marker = id(expr)
        if marker in active:
            return DceValuePurity8616.UNKNOWN
        active.add(marker)
        try:
            return self._expr_value_purity_dispatch_8616(expr, active)
        finally:
            active.remove(marker)

    def _expr_value_purity_dispatch_8616(self, expr: object, active: set[int]) -> DceValuePurity8616:
        """Dispatch one expression node to its shape-specific purity arm."""
        if isinstance(expr, CConstant):
            return DceValuePurity8616.LOCAL_VALUE
        if type(expr).__name__ == "CDirtyExpression":
            return self._dirty_value_purity_8616(expr)
        if isinstance(expr, CTypeCast):
            return self._typecast_value_purity_8616(expr, active)
        if isinstance(expr, CVariable):
            return self._cvariable_purity_8616(expr)
        if isinstance(expr, CIndexedVariable):
            return self._indexed_value_purity_8616(expr)
        if isinstance(expr, CVariableField):
            return self._variable_field_purity_8616(expr, active)
        if isinstance(expr, CFunctionCall):
            return self._call_value_purity_8616(expr)
        if isinstance(expr, CUnaryOp):
            return self._unary_value_purity_8616(expr, active)
        return self._binary_value_purity_8616(expr, active)

    def _typecast_value_purity_8616(self, expr: object, active: set[int]) -> DceValuePurity8616:
        """Classify purity for a type-cast wrapper by unwrapping its operand."""
        return self._expr_value_purity_8616(_dynamic_dce_getattr_8616(expr, "expr", None), active)

    def _indexed_value_purity_8616(self, expr: object) -> DceValuePurity8616:
        """Classify purity for an indexed (memory-shaped) variable read."""
        return (
            DceValuePurity8616.GLOBAL_MEMORY_READ
            if self._is_global_indexed_read_8616(expr)
            else DceValuePurity8616.UNKNOWN
        )

    def _binary_value_purity_8616(self, expr: object, active: set[int]) -> DceValuePurity8616:
        """Classify purity for a pure binary-op by merging operand purities."""
        if not (
            isinstance(expr, CBinaryOp)
            and _dynamic_dce_getattr_8616(expr, "op", None) in PURE_LOCAL_BINARY_OPS_8616
        ):
            return DceValuePurity8616.UNKNOWN
        return self._merge_value_purity_8616(
            self._expr_value_purity_8616(_dynamic_dce_getattr_8616(expr, "lhs", None), active),
            self._expr_value_purity_8616(_dynamic_dce_getattr_8616(expr, "rhs", None), active),
        )

    def _dirty_value_purity_8616(self, expr: object) -> DceValuePurity8616:
        """Classify purity for a dirty-expression carrier."""
        return (
            DceValuePurity8616.LOCAL_VALUE
            if self._dirty_is_storage_free_temp_8616(expr)
            or bool(_dynamic_dce_getattr_8616(self.codegen, "_inertia_dce_allow_dirty_value_reads_8616", False))
            else DceValuePurity8616.UNKNOWN
        )

    def _cvariable_purity_8616(self, expr: object) -> DceValuePurity8616:
        """Classify purity for a plain variable read."""
        var = _dynamic_dce_getattr_8616(expr, "variable", None)
        if isinstance(var, (SimStackVariable, SimRegisterVariable, SimTemporaryVariable)):
            return DceValuePurity8616.LOCAL_VALUE
        return (
            DceValuePurity8616.GLOBAL_MEMORY_READ
            if isinstance(var, SimMemoryVariable)
            else DceValuePurity8616.UNKNOWN
        )

    def _call_value_purity_8616(self, expr: CFunctionCall) -> DceValuePurity8616:
        """Classify purity for a call expression against the pure-helper allowlist."""
        if self._is_pure_address_helper_call_8616(expr):
            return DceValuePurity8616.LOCAL_VALUE
        return (
            DceValuePurity8616.GLOBAL_MEMORY_READ
            if self._is_pure_memory_read_helper_call_8616(expr)
            else DceValuePurity8616.UNKNOWN
        )

    def _variable_field_purity_8616(self, expr: object, active: set[int]) -> DceValuePurity8616:
        """Classify purity for a struct/union field read against the active visit set."""
        base_purity = self._expr_value_purity_8616(
            _dynamic_dce_getattr_8616(expr, "variable", None),
            active,
        )
        # Reading an already-typed aggregate value is not pointer dereferencing.
        local_value_projection = (
            base_purity is DceValuePurity8616.LOCAL_VALUE
            and not _dynamic_dce_getattr_8616(expr, "var_is_ptr", True)
            and isinstance(_dynamic_dce_getattr_8616(_dynamic_dce_getattr_8616(expr, "variable", None), "type", None), SimStruct)
        )
        if local_value_projection:
            return DceValuePurity8616.LOCAL_VALUE
        return (
            DceValuePurity8616.GLOBAL_MEMORY_READ
            if base_purity is DceValuePurity8616.GLOBAL_MEMORY_READ
            else DceValuePurity8616.UNKNOWN
        )

    def _unary_value_purity_8616(self, expr: object, active: set[int]) -> DceValuePurity8616:
        """Classify purity for a unary-op expression against the active visit set."""
        op = _dynamic_dce_getattr_8616(expr, "op", None)
        operand = _dynamic_dce_getattr_8616(expr, "operand", None)
        if op == "Dereference":
            if is_pure_local_array_read_8616(expr):
                return DceValuePurity8616.LOCAL_VALUE
            return (
                DceValuePurity8616.GLOBAL_MEMORY_READ
                if self._address_expr_is_pure_global_read_address_8616(operand)
                and self._address_expr_has_global_read_anchor_8616(operand)
                else DceValuePurity8616.UNKNOWN
            )
        if op in {"Reference", "AddressOf"}:
            return (
                DceValuePurity8616.LOCAL_VALUE
                if self._address_expr_is_pure_global_read_address_8616(expr)
                else DceValuePurity8616.UNKNOWN
            )
        if op in PURE_LOCAL_UNARY_OPS_8616:
            return self._expr_value_purity_8616(operand, active)
        return DceValuePurity8616.UNKNOWN

    def _expr_is_discardable_value_8616(self, expr: object) -> cython.bint:
        return self._expr_value_purity_8616(expr) in {
            DceValuePurity8616.LOCAL_VALUE,
            DceValuePurity8616.GLOBAL_MEMORY_READ,
        }

    def _expr_contains_memory_read_shape_8616(self, expr: object) -> cython.bint:
        node: object
        for node in self._iter_with_root(expr):
            if isinstance(node, CUnaryOp) and _dynamic_dce_getattr_8616(node, "op", None) == "Dereference":
                return True
            if isinstance(node, CIndexedVariable):
                return True
            if isinstance(node, CFunctionCall) and self._is_pure_memory_read_helper_call_8616(node):
                return True
            if self._is_direct_memory_variable_8616(node):
                return True
        return False

    def _rhs_evaluation_is_proven_unobservable_8616(self, expr: object) -> cython.bint:
        """True when evaluating an overwritten RHS cannot affect program state."""
        node: object
        if expr is None or self._rhs_has_side_effects(expr):
            return False
        if self._expr_contains_memory_read_shape_8616(expr):
            return False
        for node in self._iter_with_root(expr):
            if self._unobservable_node_gate_8616(node):
                return False
        return True

    def _unobservable_node_gate_8616(self, node: object) -> cython.bint:
        """Return True when one scanned node makes an overwritten RHS observable."""
        if isinstance(node, CAssignment):
            return True
        if isinstance(node, CFunctionCall) and not self._is_pure_address_helper_call_8616(node):
            return True
        if isinstance(node, CStructField):
            return True
        if isinstance(node, CIndexedVariable):
            return True
        if isinstance(node, CFakeVariable):
            return False
        if type(node).__name__ == "CDirtyExpression":
            return False
        if isinstance(node, CVariable):
            return isinstance(node.variable, SimMemoryVariable)
        if isinstance(node, CTypeCast):
            return False
        if isinstance(node, CUnaryOp):
            return node.op not in (PURE_LOCAL_UNARY_OPS_8616 | {"Reference", "AddressOf"})
        return bool(isinstance(node, CBinaryOp) and node.op not in PURE_LOCAL_BINARY_OPS_8616)

    def _dirty_lhs_delete_proven_8616(self, lhs: object, rhs: object) -> cython.bint:
        if self._dirty_is_storage_free_temp_8616(lhs):
            return (
                self._expr_is_discardable_dead_value_8616(rhs)
                or self._rhs_is_pure_stack_base_carrier_8616(rhs)
                or self._expr_is_pure_local_value_8616(rhs)
            )
        return (
            self._dirty_has_storage_provenance_8616(lhs)
            and self._expr_is_discardable_dead_value_8616(rhs)
            and self._expr_contains_memory_read_shape_8616(rhs)
        )

    def _transparent_empty_8616(self, stmt: object) -> cython.bint:
        if not isinstance(stmt, CStatements):
            return False
        return all(self._transparent_empty_8616(child) for child in builtins.iter(list(_dynamic_dce_getattr_8616(stmt, "statements", ()) or ())))

    def _transparent_single_assignment_8616(self, stmt: object) -> CAssignment | None:
        if isinstance(stmt, CAssignment):
            return stmt
        if not isinstance(stmt, CStatements):
            return None
        # Dynamic angr/codegen structured-C compatibility boundary.
        nested: list[object] = list(_dynamic_dce_getattr_8616(stmt, "statements", ()) or ())
        if len(nested) != 1:
            return None
        return self._transparent_single_assignment_8616(nested[0])

    def _transparent_first_assignment_8616(self, stmt: object) -> CAssignment | None:
        child: object
        if isinstance(stmt, CAssignment):
            return stmt
        if not isinstance(stmt, CStatements):
            return None
        for child in list(_dynamic_dce_getattr_8616(stmt, "statements", ()) or ()):
            if self._transparent_empty_8616(child):
                continue
            return self._transparent_first_assignment_8616(child)
        return None

    def _transparent_last_assignment_8616(self, stmt: object) -> CAssignment | None:
        child: object
        if isinstance(stmt, CAssignment):
            return stmt
        if not isinstance(stmt, CStatements):
            return None
        for child in reversed(list(_dynamic_dce_getattr_8616(stmt, "statements", ()) or ())):
            if self._transparent_empty_8616(child):
                continue
            return self._transparent_last_assignment_8616(child)
        return None

    def _duplicate_assignment_pair_is_definitely_dead_8616(self, 
        first_assignment: object,
        second_assignment: object,
    ) -> cython.bint:
        if not isinstance(first_assignment, CAssignment) or not isinstance(second_assignment, CAssignment):
            return False
        if not same_local_value_expression_8616(first_assignment.lhs, second_assignment.lhs):
            return False
        if not same_local_value_expression_8616(first_assignment.rhs, second_assignment.rhs):
            return False
        lhs = _dynamic_dce_getattr_8616(second_assignment, "lhs", None)
        rhs = _dynamic_dce_getattr_8616(second_assignment, "rhs", None)
        return (
            self._is_plain_local_lvalue_8616(lhs)
            and self._expr_is_pure_local_value_8616(rhs)
            and not assignment_reads_destination_8616(lhs, rhs)
        )

    def _adjacent_duplicate_assignment_is_definitely_dead_8616(self, first: object, second: object) -> cython.bint:
        first_assignment = self._transparent_last_assignment_8616(first)
        second_assignment = self._transparent_first_assignment_8616(second)
        return self._duplicate_assignment_pair_is_definitely_dead_8616(first_assignment, second_assignment)

    def _remove_first_transparent_assignment_8616(self, 
        stmt: object,
        assignment: CAssignment,
    ) -> tuple[object | None, cython.bint]:
        first_assignment: object
        new_child: object
        child: object
        index: object
        if isinstance(stmt, CAssignment):
            if stmt is assignment:
                return None, True
            return stmt, False
        if not isinstance(stmt, CStatements):
            return stmt, False

        nested = list(_dynamic_dce_getattr_8616(stmt, "statements", ()) or ())
        for index, child in enumerate(nested):
            if self._transparent_empty_8616(child):
                continue
            first_assignment = self._transparent_first_assignment_8616(child)
            if first_assignment is None:
                return stmt, False
            new_child, removed = self._remove_first_transparent_assignment_8616(child, assignment)
            if not removed:
                return stmt, False
            if new_child is None or self._transparent_empty_8616(new_child):
                del nested[index]
            else:
                nested = [new_child if nested_index == index else nested_item for nested_index, nested_item in builtins.iter(enumerate(nested))]
            stmt.statements = nested
            if not nested:
                return None, True
            return stmt, True
        return stmt, False

    def _prune_adjacent_duplicate_assignments_8616(self, statements: object) -> cython.bint:
        pruned_next_stmt: object
        stmts = list(_dynamic_dce_getattr_8616(statements, "statements", ()) or ())
        if len(stmts) < 2:
            return False
        new_stmts: list[object] = []
        block_changed = False
        i = 0
        while i < len(stmts):
            stmt = stmts[i]
            next_stmt = stmts[i + 1] if i + 1 < len(stmts) else None
            stmt_assignment = self._transparent_last_assignment_8616(stmt)
            next_assignment = self._transparent_first_assignment_8616(next_stmt)
            if isinstance(stmt_assignment, CAssignment) and isinstance(next_assignment, CAssignment):
                same_assignment = _same_c_expression_8616(
                    _dynamic_dce_getattr_8616(stmt_assignment, "lhs", None),
                    _dynamic_dce_getattr_8616(next_assignment, "lhs", None),
                ) and _same_c_expression_8616(
                    _dynamic_dce_getattr_8616(stmt_assignment, "rhs", None),
                    _dynamic_dce_getattr_8616(next_assignment, "rhs", None),
                )
                if same_assignment:
                    self._bump_codegen_counter_8616("dce_duplicate_assignment_candidates")
                    if self._adjacent_duplicate_assignment_is_definitely_dead_8616(stmt, next_stmt):
                        pruned_next_stmt, removed = self._remove_first_transparent_assignment_8616(
                            next_stmt,
                            next_assignment,
                        )
                        if not removed:
                            self._bump_codegen_counter_8616("dce_duplicate_assignment_refused")
                            new_stmts.append(stmt)
                            i += 1
                            continue
                        self._bump_codegen_counter_8616("dce_candidates")
                        self._bump_codegen_counter_8616("dce_deleted")
                        self._bump_codegen_counter_8616("dce_duplicate_assignment_deleted")
                        new_stmts.append(stmt)
                        if pruned_next_stmt is not None:
                            new_stmts.append(pruned_next_stmt)
                        self.changed = True
                        block_changed = True
                        i += 2
                        continue
                    self._bump_codegen_counter_8616("dce_duplicate_assignment_refused")
            new_stmts.append(stmt)
            i += 1
        if block_changed:
            # Dynamic angr/codegen statement-block compatibility boundary.
            typing.cast(typing.Any, statements).statements = new_stmts
        return block_changed

    def _rhs_is_pure_stack_base_carrier_8616(self, rhs: object) -> cython.bint:
        node: object
        if rhs is None or self._rhs_has_side_effects(rhs):
            return False
        saw_stack_base = isinstance(rhs, CFakeVariable) and _dynamic_dce_getattr_8616(rhs, "name", None) == "stack_base"
        for node in self._iter_with_root(rhs):
            if isinstance(node, CFakeVariable) and _dynamic_dce_getattr_8616(node, "name", None) == "stack_base":
                saw_stack_base = True
                continue
            if isinstance(node, CFunctionCall):
                return False
            if isinstance(node, CUnaryOp) and _dynamic_dce_getattr_8616(node, "op", None) not in {"Reference", "AddressOf"}:
                return False
            if isinstance(node, CBinaryOp) and _dynamic_dce_getattr_8616(node, "op", None) not in {"Add", "Sub"}:
                return False
        return saw_stack_base

    def _callsite_materialization_complete_or_no_calls_8616(self) -> cython.bint:
        node: object
        if hasattr(self.codegen, "_inertia_callsite_materialization_stats"):
            try:
                from inertia.postprocess.callsite_stack_metadata import _callsite_materialization_complete_8616

                return bool(_callsite_materialization_complete_8616(self.codegen))
            except Exception:
                return False
        for node in _iter_c_nodes_deep_8616(self.root):
            if isinstance(node, CFunctionCall) and not self._is_pure_generated_helper_call_8616(node):
                return False
        return True

    def _callsite_materialization_proven_complete_8616(self) -> cython.bint:
        if not hasattr(self.codegen, "_inertia_callsite_materialization_stats"):
            return False
        try:
            from inertia.postprocess.callsite_stack_metadata import _callsite_materialization_complete_8616

            return bool(_callsite_materialization_complete_8616(self.codegen))
        except Exception:
            return False

    def _debug_node_shape_8616(self, node: object) -> str:
        statements: object
        def _expr_shape(expr: object, depth: cython.longlong = 0) -> str:
            if expr is None:
                return "None"
            name = type(expr).__name__
            if depth >= 2:
                return name
            if isinstance(expr, CBinaryOp):
                return (
                    f"{name}:{expr.op}("
                    f"{_expr_shape(expr.lhs, depth + 1)},"
                    f"{_expr_shape(expr.rhs, depth + 1)})"
                )
            if isinstance(expr, CUnaryOp):
                return f"{name}:{expr.op}({_expr_shape(expr.operand, depth + 1)})"
            if isinstance(expr, CFunctionCall):
                return f"{name}:{self._call_name_8616(expr)}"
            return name

        parts = [type(node).__name__]
        parts += self._debug_node_attr_shapes_8616(node)
        # Dynamic angr/codegen structured-C compatibility boundary.
        statements = _dynamic_dce_getattr_8616(node, "statements", None)
        if statements is not None:
            items = list(statements or ())
            parts.append(
                "statements=["
                + ",".join(type(item).__name__ for item in iter(items[:8]))
                + (",..." if len(items) > 8 else "")
                + "]"
            )
        # Dynamic angr/codegen structured-C compatibility boundary.
        pairs = _dynamic_dce_getattr_8616(node, "condition_and_nodes", None)
        if pairs:
            parts.append("condition_and_nodes=[" + ",".join(self._debug_pair_shapes_8616(pairs, _expr_shape)) + "]")
        return " ".join(parts)

    def _debug_node_attr_shapes_8616(self, node: object) -> list[str]:
        """Collect `attr=type` shape strings for the node's child attributes."""
        child: object
        attr: object
        parts: list[str] = []
        for attr in (
            "condition",
            "cond",
            "expr",
            "body",
            "else_node",
            "iftrue",
            "iffalse",
            "true_node",
            "false_node",
        ):
            # Dynamic angr/codegen structured-C compatibility boundary.
            child = _dynamic_dce_getattr_8616(node, attr, None)
            if child is not None:
                parts.append(f"{attr}={type(child).__name__}")
        return parts

    def _debug_pair_shapes_8616(self, pairs: Iterable[object], expr_shape: Callable[[object], str]) -> list[str]:
        """Format up to four condition->body pair shapes."""
        pair: object
        pair_shapes: list[str] = []
        for pair in tuple(pairs)[:4]:
            if not isinstance(pair, (tuple, list)) or len(pair) < 2:
                pair_shapes.append(type(pair).__name__)
                continue
            cond, body = pair[0], pair[1]
            pair_shapes.append(f"{expr_shape(cond)}->{type(body).__name__}")
        return pair_shapes

    def _iter_switch_case_bodies_8616(self, cases: object) -> Iterator[object]:
        item: object
        if isinstance(cases, dict):
            yield from cases.values()
            return
        case_items = tuple(cases) if isinstance(cases, Iterable) else ()
        for item in case_items:
            if isinstance(item, tuple):
                if len(item) >= 2:
                    yield item[1]
                continue
            yield item

    def _iter_statement_blocks(self, root: object) -> Iterator[object]:
        node: object
        stmt: object
        seen: set[cython.longlong] = set()
        stack = [root]
        while stack:
            node = stack.pop()
            if node is None:
                continue
            node_id = id(node)
            if node_id in seen:
                continue
            seen.add(node_id)
            if hasattr(node, "statements"):
                yield node
                for stmt in list(_dynamic_dce_getattr_8616(node, "statements", ()) or ()):
                    stack.append(stmt)  # noqa: PERF402
            self._push_block_children_8616(node, stack)

    def _push_block_children_8616(self, node: object, stack: list[object]) -> None:
        """Visit canonical structured children, including statement-valued headers."""
        attr: object
        for attr in _structured_slot_names_8616(node):
            value = _dynamic_dce_getattr_8616(node, attr, None)
            stack.extend(_iter_c_node_children_8616(value))

    def _collect_stmt_reads(self, stmt: object) -> set[tuple[str, int | str]]:
        """Consume typed reads in one statement and its non-body loop headers."""
        attr: object
        child: object
        reads = self._collect_for_header_reads_8616(stmt)

        def _collect_expr(expr: object) -> None:
            key: tuple[str, int | str] | None
            node: object
            for node in self._iter_with_root(expr):
                key = self._node_key(node)
                if key is not None:
                    reads.add(key)

        if isinstance(stmt, CAssignment):
            rhs = _dynamic_dce_getattr_8616(stmt, "rhs", None)
            _collect_expr(rhs)
            lhs = _dynamic_dce_getattr_8616(stmt, "lhs", None)
            if self._lhs_needs_read_scan_8616(lhs):
                _collect_expr(lhs)
            return reads

        condition_roots = self._stmt_condition_roots_8616(stmt)
        if condition_roots:
            for child in condition_roots:
                _collect_expr(child)
            return reads

        # Structured containers own child statement blocks; their parent block
        # only semantically reads the container guard. Counting the whole child
        # body here creates fake "outside" uses for nested dead assignments.
        for attr in (
            "statements",
            "body",
            "else_node",
            "iftrue",
            "iffalse",
            "true_node",
            "false_node",
            "cases",
            "default",
        ):
            if _dynamic_dce_getattr_8616(stmt, attr, None) is not None:
                return reads

        _collect_expr(stmt)
        return reads

    def _collect_for_header_reads_8616(self, stmt: object) -> set[tuple[str, int | str]]:
        """Read loop headers as statements, excluding plain write destinations."""
        header: object
        header_statement: object
        reads: set[tuple[str, int | str]] = set()
        if not isinstance(stmt, CForLoop):
            return reads
        # Headers execute in the enclosing scope, not in the separate body
        # block. RHS/address consumers remain visible to every read census.
        for header in (stmt.initializer, stmt.iterator):
            statements = header.statements if isinstance(header, CStatements) else (header,)
            for header_statement in statements:
                reads.update(self._collect_stmt_reads(header_statement))
        return reads

    def _lhs_needs_read_scan_8616(self, lhs: object) -> cython.bint:
        """Return True when an assignment LHS shape contributes read keys."""
        return (
            (isinstance(lhs, CUnaryOp)
            and _dynamic_dce_getattr_8616(lhs, "op", None) in {"Dereference", "Reference"})
            or isinstance(lhs, (CFunctionCall, CIndexedVariable, CStructField, CTypeCast, CVariableField))
        )

    def _stmt_condition_roots_8616(self, stmt: object) -> list[object]:
        """Collect the guard/condition expression roots of one statement."""
        child: object
        attr: object
        pair: object
        condition_roots: list[object] = []
        for attr in ("condition", "cond", "expr", "retval"):
            child = _dynamic_dce_getattr_8616(stmt, attr, None)
            if child is not None:
                condition_roots.append(child)
        condition_and_nodes = _dynamic_dce_getattr_8616(stmt, "condition_and_nodes", None)
        if condition_and_nodes:
            for pair in condition_and_nodes:
                if len(pair) >= 1:
                    condition_roots.append(pair[0])
        return condition_roots

    def _collect_nested_stmt_reads(self, stmt: object) -> set[tuple[str, int | str]]:
        child: object
        node: object
        attr: object
        child_stmt: object
        pair: object
        reads = set(self._collect_stmt_reads(stmt))
        work: list[object] = []
        seen: set[cython.longlong] = set()
        for attr in (
            "body",
            "initializer",
            "iterator",
            "else_node",
            "iftrue",
            "iffalse",
            "true_node",
            "false_node",
            "default",
        ):
            child = _dynamic_dce_getattr_8616(stmt, attr, None)
            if child is not None:
                work.append(child)
        for pair in _dynamic_dce_getattr_8616(stmt, "condition_and_nodes", ()) or ():
            if len(pair) >= 2:
                work.append(pair[1])
        cases = _dynamic_dce_getattr_8616(stmt, "cases", None)
        work.extend(self._iter_switch_case_bodies_8616(cases))

        while work:
            node = work.pop()
            if node is None:
                continue
            node_id = id(node)
            if node_id in seen:
                continue
            seen.add(node_id)
            if hasattr(node, "statements"):
                for child_stmt in list(_dynamic_dce_getattr_8616(node, "statements", ()) or ()):
                    reads.update(self._collect_stmt_reads(child_stmt))
                    work.append(child_stmt)
                continue
            reads.update(self._collect_stmt_reads(node))
        return reads

    def _collect_read_counts_by_block(self, 
        root: object,
    ) -> tuple[dict[tuple[str, int | str], cython.longlong], dict[cython.longlong, dict[tuple[str, int | str], cython.longlong]]]:
        block: object
        key: tuple[str, int | str]
        stmt: object
        total_reads: dict[tuple[str, int | str], cython.longlong] = {}
        block_reads: dict[cython.longlong, dict[tuple[str, int | str], cython.longlong]] = {}
        for block in self._iter_statement_blocks(root):
            local_reads: dict[tuple[str, int | str], cython.longlong] = {}
            for stmt in list(_dynamic_dce_getattr_8616(block, "statements", ()) or ()):
                for key in self._collect_stmt_reads(stmt):
                    total_reads[key] = total_reads.get(key, 0) + 1
                    local_reads[key] = local_reads.get(key, 0) + 1
            block_reads[id(block)] = local_reads
        return total_reads, block_reads

    def _collect_loop_backedge_reads_by_block_8616(self, 
        root: object,
    ) -> dict[cython.longlong, frozenset[tuple[str, int | str]]]:
        """Return reads that remain live across each structured loop backedge.

        A source variable written near the end of a loop body may feed a read
        near the beginning of the next iteration. Straight-line backward
        liveness cannot see that edge. AIL virtual values are SSA identities,
        however, and cannot be loop-carried through a same-identity backedge;
        preserving them here retains dead post-materialization carrier cycles.
        """
        body: object
        body_block: object
        body_stmt: object
        container: object
        stmt: object
        mutable_reads: dict[cython.longlong, set[tuple[str, int | str]]] = {}
        for container in self._iter_statement_blocks(root):
            statements = tuple(_dynamic_dce_getattr_8616(container, "statements", ()) or ())
            for stmt in statements:
                if type(stmt).__name__ not in {"CDoWhileLoop", "CForLoop", "CWhileLoop"}:
                    continue
                body = _dynamic_dce_getattr_8616(stmt, "body", None)
                if body is None:
                    continue
                body_blocks = tuple(self._iter_statement_blocks(body))
                loop_reads = set(self._collect_stmt_reads(stmt))
                for body_block in body_blocks:
                    for body_stmt in tuple(_dynamic_dce_getattr_8616(body_block, "statements", ()) or ()):
                        loop_reads.update(self._collect_stmt_reads(body_stmt))
                for body_block in body_blocks:
                    mutable_reads.setdefault(id(body_block), set()).update(
                        key for key in iter(loop_reads) if not key[0].startswith("dirty")
                    )
        return {block_id: frozenset(reads) for block_id, reads in builtins.iter(mutable_reads.items())}

    def _collect_observable_read_counts_8616(self, root: object) -> dict[tuple[str, int | str], cython.longlong]:
        block: object
        key: tuple[str, int | str]
        stmt: object
        reads: dict[tuple[str, int | str], cython.longlong] = {}
        for block in self._iter_statement_blocks(root):
            # Dynamic angr/codegen statement-block compatibility boundary.
            for stmt in list(_dynamic_dce_getattr_8616(block, "statements", ()) or ()):
                if not isinstance(stmt, CAssignment):
                    for key in self._collect_stmt_reads(stmt):
                        reads[key] = reads.get(key, 0) + 1
                    continue
                rhs = stmt.rhs
                if self._dirty_is_storage_free_carrier_8616(stmt.lhs) and not self._rhs_has_side_effects(
                    rhs
                ) and not self._expr_contains_memory_read_shape_8616(rhs):
                    continue
                for key in self._collect_stmt_reads(stmt):
                    reads[key] = reads.get(key, 0) + 1
        return reads

    def _collect_storage_free_dirty_carrier_read_counts_8616(self, root: object) -> dict[tuple[str, int | str], cython.longlong]:
        block: object
        key: tuple[str, int | str]
        stmt: object
        reads: dict[tuple[str, int | str], cython.longlong] = {}
        for block in self._iter_statement_blocks(root):
            # Dynamic angr/codegen statement-block compatibility boundary.
            for stmt in list(_dynamic_dce_getattr_8616(block, "statements", ()) or ()):
                if not isinstance(stmt, CAssignment):
                    continue
                rhs = stmt.rhs
                if not self._dirty_is_storage_free_carrier_8616(stmt.lhs) or self._rhs_has_side_effects(
                    rhs
                ) or self._expr_contains_memory_read_shape_8616(rhs):
                    continue
                for key in self._collect_stmt_reads(stmt):
                    reads[key] = reads.get(key, 0) + 1
        return reads

    def _collect_dirty_carrier_read_counts_8616(self, root: object) -> dict[tuple[str, int | str], cython.longlong]:
        block: object
        key: tuple[str, int | str]
        stmt: object
        reads: dict[tuple[str, int | str], cython.longlong] = {}
        for block in self._iter_statement_blocks(root):
            # Dynamic angr/codegen statement-block compatibility boundary.
            for stmt in list(_dynamic_dce_getattr_8616(block, "statements", ()) or ()):
                if not isinstance(stmt, CAssignment):
                    continue
                rhs = stmt.rhs
                if self._dirty_key(stmt.lhs) is None or self._rhs_has_side_effects(rhs):
                    continue
                for key in self._collect_stmt_reads(stmt):
                    reads[key] = reads.get(key, 0) + 1
        return reads

    def _is_temp_like_var(self, var_node: CVariable) -> cython.bint:
        name = self._var_name(var_node)
        if not name:
            return False
        return name.startswith(("vvar_", "tmp_", "ir_"))

    def _lhs_key_and_name_8616(self, lhs: object) -> tuple[tuple[str, int | str] | None, tuple[str, str] | None, cython.bint]:
        dirty_key: tuple[str, int | str] | None
        lhs_var: CVariable | None
        dirty_key = self._dirty_key(lhs)
        if dirty_key is not None:
            # Dirty expressions carry VEX/AIL virtual register and flag
            # provenance. They are not ordinary emitted C temporaries, and DCE
            # must not delete them without a stronger typed proof that later
            # materialization no longer needs the carrier.
            if self._dirty_is_storage_free_temp_8616(lhs):
                return dirty_key, ("dirty", str(dirty_key[1])), True
            return dirty_key, ("dirty", str(dirty_key[1])), False
        if self._is_observable_lvalue(lhs):
            return None, None, False
        lhs_var = self._lhs_variable_8616(lhs)
        if lhs_var is None:
            return None, None, False
        return self._var_key(lhs_var), ("name", self._var_name(lhs_var)), self._is_temp_like_var(lhs_var)

    def _argument_keys_8616(self) -> tuple[set[tuple[str, int | str]], set[tuple[str, str]]]:
        arg: object
        name: object
        # Dynamic codegen compatibility boundary.
        cfunc_obj = _dynamic_dce_getattr_8616(self.codegen, "cfunc", None)
        keys: set[tuple[str, int | str]] = set()
        name_keys: set[tuple[str, str]] = set()
        for arg in tuple(_dynamic_dce_getattr_8616(cfunc_obj, "arg_list", ()) or ()):
            if not isinstance(arg, CVariable):
                continue
            keys.add(self._var_key(arg))
            name = self._var_name(arg)
            if name:
                name_keys.add(("name", name))
        prototype = _dynamic_dce_getattr_8616(cfunc_obj, "functy", None) or _dynamic_dce_getattr_8616(cfunc_obj, "prototype", None)
        for name in tuple(_dynamic_dce_getattr_8616(prototype, "arg_names", ()) or ()):
            if isinstance(name, str) and name:
                name_keys.add(("name", name))
        return keys, name_keys

    def _stack_offset_from_plain_lvalue_8616(self, lhs: object) -> int | None:
        """Return the proven machine-BP offset for a plain stack lvalue."""
        lhs_var: object
        lhs_var = self._lhs_variable_8616(lhs)
        if lhs_var is None:
            return None
        variable = _dynamic_dce_getattr_8616(lhs_var, "variable", None)
        if not isinstance(variable, SimStackVariable):
            return None
        offset = machine_bp_offset_for_stack_variable_8616(self.codegen, variable)
        return int(offset) if isinstance(offset, int) else None

    def _has_direct_stack_write_evidence_for_offset_8616(self, offset: int | None) -> cython.bint:
        attr: object
        item: object
        offset_key: object
        pair: object
        if not isinstance(offset, int):
            return False
        for attr, offset_key in (
            ("_inertia_direct_stack_move_evidence_8616", "dst_offset"),
            ("_inertia_direct_stack_update_evidence_8616", "offset"),
        ):
            evidence = _dynamic_dce_getattr_8616(self.codegen, attr, ()) or ()
            for item in evidence:
                pairs = (
                    tuple(item.items())
                    if isinstance(item, dict)
                    else tuple(item)
                    if isinstance(item, (tuple, list))
                    else ()
                )
                for pair in pairs:
                    if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                        continue
                    key_item, value = pair
                    if key_item == offset_key and value == offset:
                        return True
        return False

    def _node_has_instruction_evidence_8616(self, node: object) -> cython.bint:
        item: object
        for item in self._iter_with_root(node):
            tags = _dynamic_dce_getattr_8616(item, "tags", None)
            if isinstance(tags, dict) and isinstance(tags.get("ins_addr"), int):
                return True
        return False

    def run_8616_part2(self) -> tuple[cython.bint, object]:
        """Collect statement and expression evidence for the pass."""
        self.consumed_boolean_carrier_addrs = frozenset(
            address
            for address in iter(
                _dynamic_dce_getattr_8616(
                    self.codegen,
                    "_inertia_consumed_direct_global_boolean_carrier_ins_addrs_8616",
                    (),
                )
                or ()
            )
            if isinstance(address, int)
        )
        return False, None

    def _stmt_is_consumed_boolean_carrier_8616(self, stmt: object) -> cython.bint:
        """Return whether semantic lowering consumed this exact instruction."""
        tags = _dynamic_dce_getattr_8616(stmt, "tags", None)
        ins_addr = tags.get("ins_addr") if isinstance(tags, dict) else None
        return isinstance(ins_addr, int) and ins_addr in self.consumed_boolean_carrier_addrs

    def run_8616_part3(self) -> tuple[cython.bint, object]:
        """Collect liveness, alias, and carrier evidence for the pass."""
        self.consumed_call_cleanup_carrier_addrs = frozenset(
            address
            for address in iter(
                _dynamic_dce_getattr_8616(
                    self.codegen,
                    "_inertia_consumed_call_cleanup_carrier_ins_addrs_8616",
                    (),
                )
                or ()
            )
            if isinstance(address, int)
        )
        return False, None

    def _stmt_is_consumed_call_cleanup_carrier_8616(self, stmt: object) -> cython.bint:
        """Return whether call lowering consumed this exact cleanup instruction."""
        tags = _dynamic_dce_getattr_8616(stmt, "tags", None)
        ins_addr = tags.get("ins_addr") if isinstance(tags, dict) else None
        return (
            isinstance(ins_addr, int)
            and ins_addr in self.consumed_call_cleanup_carrier_addrs
        )

    def _is_function_argument_lvalue_8616(self, 
        lhs: object,
        key: object,
        name_key: object,
    ) -> cython.bint:
        argument_keys, argument_name_keys = self._argument_keys_8616()
        if key in argument_keys or (name_key is not None and name_key in argument_name_keys):
            return True
        offset = self._stack_offset_from_plain_lvalue_8616(lhs)
        return isinstance(offset, int) and offset >= 4

    def _drop_pruned_codegen_declarations_8616(self) -> cython.bint:
        """Remove declaration table entries whose generated assignments were eliminated."""
        if not self.pruned_decl_keys:
            return False
        referenced_keys = {self._var_key(node) for node in builtins.iter(self._iter_with_root(self.root)) if isinstance(node, CVariable)}
        argument_keys, _argument_names = self._argument_keys_8616()
        dead_keys = frozenset(self.pruned_decl_keys - referenced_keys - argument_keys)
        return bool(prune_dce_proven_declarations_8616(
            self.codegen, dead_keys=dead_keys, key_of=self._var_key,
        ))

    def _collect_defined_keys_8616(self, root_node: object) -> set[tuple[str, int | str]]:
        lhs_key: tuple[str, int | str] | None
        node: object
        defined: set[tuple[str, int | str]] = set()
        for node in self._iter_with_root(root_node):
            if not isinstance(node, CAssignment):
                continue
            lhs_key, _lhs_name_key, _lhs_temp_like = self._lhs_key_and_name_8616(_dynamic_dce_getattr_8616(node, "lhs", None))
            if lhs_key is not None:
                defined.add(lhs_key)
        return defined

    def _rhs_is_unproven_dirty_register_carrier_8616(self, 
        rhs: object,
        defined_keys: set[tuple[str, int | str]],
    ) -> cython.bint:
        key: tuple[str, int | str] | None
        while isinstance(rhs, CTypeCast):
            rhs = _dynamic_dce_getattr_8616(rhs, "expr", None)
        if type(rhs).__name__ != "CDirtyExpression":
            return False
        key = self._dirty_key(rhs)
        if key is None or key in defined_keys:
            return False
        dirty = self._safe_attr(rhs, "dirty", None)
        has_register_provenance = any(
            isinstance(self._safe_attr(dirty, attr, None), int) for attr in iter(("reg", "reg_offset", "parameter_reg_offset"))
        )
        has_stack_provenance = any(
            isinstance(self._safe_attr(dirty, attr, None), int) for attr in iter(("stack_offset", "parameter_stack_offset"))
        )
        return has_register_provenance and not has_stack_provenance

    def _is_dead_argument_overwrite_artifact_8616(self, 
        stmt: object,
        lhs: object,
        rhs: object,
        key: object,
        name_key: object,
        defined_keys: set[tuple[str, int | str]],
    ) -> cython.bint:
        if not self._is_plain_local_lvalue_8616(lhs):
            return False
        if not self._is_function_argument_lvalue_8616(lhs, key, name_key):
            return False
        if self._has_direct_stack_write_evidence_for_offset_8616(self._stack_offset_from_plain_lvalue_8616(lhs)):
            return False
        if self._rhs_has_side_effects(rhs):
            return False
        return self._rhs_is_unproven_dirty_register_carrier_8616(rhs, defined_keys)

    def _protected_var_keys(self) -> set[tuple[str, int | str]]:
        """Keep Lowering's live save definitions even after AST rebinding."""
        obj: object
        attr: object
        node: object
        protected: set[tuple[str, int | str]] = set()
        # Earlier passes can clone/rebind locals independently of side metadata.
        for node in _iter_c_nodes_deep_8616(self.root):
            if not isinstance(node, CAssignment) or not isinstance(node.lhs, CVariable):
                continue
            if isinstance(node.tags, dict) and (
                "inertia_x86_16_gp_stack_save" in node.tags or REGISTER_SAVE_BYTE_TAG_8616 in node.tags
            ):
                protected.add(self._var_key(node.lhs))
        attrs = (
            "_inertia_callsite_arg_sources",
            "_inertia_stack_variable_bindings",
            "_inertia_stack_canonicalization_bridges",
            "_inertia_tail_validation_widened_carriers",
            "_inertia_linear_recurrence_state",
            "_inertia_gp_stack_restore_snapshots_8616",
        )
        for attr in attrs:
            obj = _dynamic_dce_getattr_8616(self.codegen, attr, None)
            if obj is None:
                continue
            protected |= self._protected_keys_from_object_8616(obj)
        return protected

    def _protected_keys_from_object_8616(self, obj: object) -> set[tuple[str, int | str]]:
        """Collect protected var/name keys reachable from one codegen attribute object."""
        cur: object
        protected: set[tuple[str, int | str]] = set()
        work = [obj]
        seen: set[cython.longlong] = set()
        while work:
            cur = work.pop()
            cur_id = id(cur)
            if cur_id in seen:
                continue
            seen.add(cur_id)
            if isinstance(cur, CVariable):
                protected.add(self._var_key(cur))
                continue
            if isinstance(cur, dict):
                work.extend(cur.values())
                work.extend(cur.keys())
                continue
            if isinstance(cur, (list, tuple, set, frozenset)):
                work.extend(cur)
                continue
            name = cur if isinstance(cur, str) else _dynamic_dce_getattr_8616(cur, "name", None)
            if isinstance(name, str) and name:
                protected.add(("name", name))
        return protected

    def _direct_stack_move_evidence_pairs_8616(self) -> frozenset[tuple[cython.longlong, cython.longlong]]:
        """Return exact machine-BP and instruction identities for proven moves."""
        ins_addr: object
        offset: object
        item: object
        pairs: set[tuple[cython.longlong, cython.longlong]] = set()
        evidence = _dynamic_dce_getattr_8616(
            self.codegen,
            "_inertia_direct_stack_move_evidence_8616",
            (),
        ) or ()
        for item in evidence:
            values = (
                dict(item.items())
                if isinstance(item, dict)
                else dict(item)
                if isinstance(item, (tuple, list))
                else {}
            )
            offset = values.get("dst_offset")
            ins_addr = values.get("ins_addr")
            if isinstance(offset, int) and isinstance(ins_addr, int):
                pairs.add((offset, ins_addr))
        return frozenset(pairs)

    def _direct_stack_update_evidence_pairs_8616(self) -> frozenset[tuple[cython.longlong, cython.longlong]]:
        ins_addr: object
        offset: object
        item: object
        pairs: set[tuple[cython.longlong, cython.longlong]] = set()
        # Dynamic codegen evidence compatibility boundary.
        evidence = _dynamic_dce_getattr_8616(self.codegen, "_inertia_direct_stack_update_evidence_8616", ()) or ()
        for item in evidence:
            values = dict(item.items()) if isinstance(item, dict) else dict(item) if isinstance(item, (tuple, list)) else {}
            offset = values.get("offset")
            ins_addr = values.get("ins_addr")
            if isinstance(offset, int) and isinstance(ins_addr, int):
                pairs.add((offset, ins_addr))
        return frozenset(pairs)

    def run_8616_part4(self) -> tuple[cython.bint, object]:
        """Build protected/evidence pairs before the fixpoint sweep."""
        self.direct_stack_move_evidence_pairs = self._direct_stack_move_evidence_pairs_8616()
        self.direct_stack_update_evidence_pairs = self._direct_stack_update_evidence_pairs_8616()
        return False, None

    def _stmt_is_direct_stack_move_evidence_8616(self, stmt: object, lhs: object) -> cython.bint:
        """Return whether a statement materializes one exact proven stack move."""
        node: object
        offset = self._stack_offset_from_plain_lvalue_8616(lhs)
        if not isinstance(offset, int):
            return False
        for node in self._iter_with_root(stmt):
            tags = _dynamic_dce_getattr_8616(node, "tags", None)
            if isinstance(tags, dict) and (offset, tags.get("ins_addr")) in self.direct_stack_move_evidence_pairs:
                return True
        return False

    def _stmt_is_direct_stack_update_evidence_8616(self, stmt: object, lhs: object) -> cython.bint:
        node: object
        offset = self._stack_offset_from_plain_lvalue_8616(lhs)
        if not isinstance(offset, int):
            return False
        for node in self._iter_with_root(stmt):
            # Dynamic angr/codegen statement compatibility boundary.
            tags = _dynamic_dce_getattr_8616(node, "tags", None)
            if isinstance(tags, dict) and (offset, tags.get("ins_addr")) in self.direct_stack_update_evidence_pairs:
                return True
        return False

    def run_8616_part5(self) -> tuple[cython.bint, object]:
        """Run the fixed-point elimination sweep and emit the result."""
        self.protected = self._protected_var_keys()
        self.debug_optimization = os.environ.get("INERTIA_DEBUG_OPTIMIZATION", "").strip().lower() in {"1", "true", "yes", "on"}
        if self.debug_optimization:
            self._debug_stats_dump_8616()

        self.walk_context = _DceWalkContext8616(
            codegen=self.codegen,
            debug_optimization=self.debug_optimization,
            protected=self.protected,
            pruned_decl_keys=self.pruned_decl_keys,
            pruned_decl_names=self.pruned_decl_names,
            changed=self.changed,
            bump_codegen_counter=self._bump_codegen_counter_8616,
            call_name=self._call_name_8616,
            callsite_materialization_complete_or_no_calls=self._callsite_materialization_complete_or_no_calls_8616,
            callsite_materialization_proven_complete=self._callsite_materialization_proven_complete_8616,
            collect_nested_stmt_reads=self._collect_nested_stmt_reads,
            collect_stmt_reads=self._collect_stmt_reads,
            debug_node_shape=self._debug_node_shape_8616,
            dirty_is_storage_free_temp=self._dirty_is_storage_free_temp_8616,
            dirty_key=self._dirty_key,
            dirty_lhs_delete_proven=self._dirty_lhs_delete_proven_8616,
            dirty_temp_cleanup_mode=self._dirty_temp_cleanup_mode_8616,
            expr_contains_memory_read_shape=self._expr_contains_memory_read_shape_8616,
            expr_is_discardable_dead_value=self._expr_is_discardable_dead_value_8616,
            expr_is_discardable_value=self._expr_is_discardable_value_8616,
            expr_is_pure_local_value=self._expr_is_pure_local_value_8616,
            expr_value_purity=self._expr_value_purity_8616,
            has_direct_stack_write_evidence_for_offset=self._has_direct_stack_write_evidence_for_offset_8616,
            is_dead_argument_overwrite_artifact=self._is_dead_argument_overwrite_artifact_8616,
            is_frame_anchor_stack_lvalue=self._is_frame_anchor_stack_lvalue_8616,
            is_function_argument_lvalue=self._is_function_argument_lvalue_8616,
            is_observable_lvalue=self._is_observable_lvalue,
            is_plain_local_lvalue=self._is_plain_local_lvalue_8616,
            is_pure_generated_helper_call=self._is_pure_generated_helper_call_8616,
            is_structured_or_control_statement=self._is_structured_or_control_statement_8616,
            iter_with_root=self._iter_with_root,
            lhs_key_and_name=self._lhs_key_and_name_8616,
            lhs_variable=self._lhs_variable_8616,
            node_has_instruction_evidence=self._node_has_instruction_evidence_8616,
            prune_adjacent_duplicate_assignments=self._prune_adjacent_duplicate_assignments_8616,
            rhs_evaluation_is_proven_unobservable=self._rhs_evaluation_is_proven_unobservable_8616,
            rhs_has_side_effects=self._rhs_has_side_effects,
            rhs_is_pure_stack_base_carrier=self._rhs_is_pure_stack_base_carrier_8616,
            rhs_is_unproven_dirty_register_carrier=self._rhs_is_unproven_dirty_register_carrier_8616,
            stack_offset_from_plain_lvalue=self._stack_offset_from_plain_lvalue_8616,
            standalone_expression_is_definitely_dead=self._standalone_expression_is_definitely_dead_8616,
            standalone_expression_payload=self._standalone_expression_payload_8616,
            stmt_is_consumed_boolean_carrier=self._stmt_is_consumed_boolean_carrier_8616,
            stmt_is_consumed_call_cleanup_carrier=self._stmt_is_consumed_call_cleanup_carrier_8616,
            stmt_is_direct_stack_move_evidence=self._stmt_is_direct_stack_move_evidence_8616,
            stmt_is_direct_stack_update_evidence=self._stmt_is_direct_stack_update_evidence_8616,
        )

        # Iterate to a fixed point: once the tail of a pure flag/setup chain is
        # deleted, earlier assignments in the same chain become provably unused.
        self.noop_conditional_stats = DceNoopConditionalPruneStats8616()
        for _ in range(128):
            if not self._dce_fixpoint_iteration_8616():
                break
        self.changed = self.walk_context.changed
        self.changed = self._prune_dead_register_carriers_to_fixpoint_8616() or self.changed
        _dynamic_dce_setattr_8616(
            self.codegen,
            "_inertia_dce_noop_conditional_prune_stats_8616",
            self.noop_conditional_stats,
        )
        self.changed = self._drop_pruned_codegen_declarations_8616() or self.changed
        if self.debug_optimization:
            self._debug_completion_dump_8616()
        return True, self.changed

    def _prune_dead_register_carriers_to_fixpoint_8616(self) -> cython.bint:
        """Alternate strong liveness with the ordinary fixpoint until the tree is stable.

        Strong liveness removes the pure register carriers that no retained
        statement reads; the ordinary sweep then retires the stack and temporary
        feeders that lost their last reader. Return whether a scan removed
        anything. The merged evidence counters are published on the codegen.
        """
        total: DceStrongLivenessStats8616 = DceStrongLivenessStats8616()
        stats: DceStrongLivenessStats8616
        changed: cython.bint = False
        for _ in range(128):
            stats = prune_dead_register_carriers_8616(self)
            total = total.merge(stats)
            if not stats.changed:
                break
            changed = True
            for _ in range(128):
                if not self._dce_fixpoint_iteration_8616():
                    break
            self.changed = self.walk_context.changed or self.changed
        if total.materialized_count:
            self._bump_codegen_counter_8616("dce_candidates", total.materialized_count)
            self._bump_codegen_counter_8616("dce_deleted", total.materialized_count)
        # Dynamic codegen compatibility boundary.
        _dynamic_dce_setattr_8616(self.codegen, "_inertia_dce_strong_liveness_stats_8616", total)
        return changed


    def _expr_debug_label_8616(self, expr: object) -> object:
        if isinstance(expr, CVariable):
            return self._var_name(expr)
        if isinstance(expr, CBinaryOp):
            return f"({self._expr_debug_label_8616(_dynamic_dce_getattr_8616(expr, 'lhs', None))} {_dynamic_dce_getattr_8616(expr, 'op', '?')} {self._expr_debug_label_8616(_dynamic_dce_getattr_8616(expr, 'rhs', None))})"
        if type(expr).__name__ == "CDirtyExpression":
            return str(self._dirty_key(expr) or "dirty")
        value = _dynamic_dce_getattr_8616(expr, "value", None)
        if isinstance(value, (int, str)):
            return str(value)
        return type(expr).__name__
    def _dump_assignment_paths_8616(self, node: object, path: str, seen_paths: set[int]) -> None:
        child: object
        default: object
        attr: object
        body: object
        case_index: object
        pair: object
        pair_index: object
        if node is None or id(node) in seen_paths:
            return
        seen_paths.add(id(node))
        if hasattr(node, "statements"):
            self._dump_block_statement_paths_8616(node, path, seen_paths)
        for attr in ("body", "else_node", "iftrue", "iffalse", "true_node", "false_node"):
            child = _dynamic_dce_getattr_8616(node, attr, None)
            if child is not None:
                self._dump_assignment_paths_8616(child, f"{path}.{attr}", seen_paths)
        # Dynamic angr/codegen structured-C compatibility boundary.
        for pair_index, pair in enumerate(_dynamic_dce_getattr_8616(node, "condition_and_nodes", ()) or ()):
            if len(pair) >= 2:
                self._dump_assignment_paths_8616(pair[1], f"{path}.cond{pair_index}", seen_paths)
        # Dynamic angr/codegen structured-C compatibility boundary.
        for case_index, body in enumerate(self._iter_switch_case_bodies_8616(_dynamic_dce_getattr_8616(node, "cases", None))):
            self._dump_assignment_paths_8616(body, f"{path}.case{case_index}", seen_paths)
        # Dynamic angr/codegen structured-C compatibility boundary.
        default = _dynamic_dce_getattr_8616(node, "default", None)
        if default is not None:
            self._dump_assignment_paths_8616(default, f"{path}.default", seen_paths)

    def _dump_block_statement_paths_8616(self, node: object, path: str, seen_paths: set[int]) -> None:
        """Dump per-statement assignment paths for one structured block (debug only)."""
        index: object
        stmt: object
        statements = list(_dynamic_dce_getattr_8616(node, "statements", ()) or ())
        for index, stmt in enumerate(statements):
            stmt_path = f"{path}.{index}"
            if isinstance(stmt, CAssignment):
                print(
                    "[optimization] dce_path "
                    f"path={stmt_path} parent_len={len(statements)} "
                    f"lhs={self._expr_debug_label_8616(_dynamic_dce_getattr_8616(stmt, 'lhs', None))} "
                    f"rhs={self._expr_debug_label_8616(_dynamic_dce_getattr_8616(stmt, 'rhs', None))} "
                    f"stmt_type={type(stmt).__name__}",
                    file=sys.stderr,
                    flush=True,
                )
            self._dump_assignment_paths_8616(stmt, stmt_path, seen_paths)

    def _debug_stats_dump_8616(self) -> None:
        """Dump per-shape DCE walk statistics (debug only)."""
        dbg_block: object
        dbg_stmt: object
        self.block_count = 0
        self.stmt_count = 0
        self.assign_count = 0
        self.class_counts = {}
        self.lhs_counts = {}
        self.lhs_samples = []
        for dbg_block in self._iter_statement_blocks(self.root):
            self.block_count += 1
            for dbg_stmt in list(_dynamic_dce_getattr_8616(dbg_block, "statements", ()) or ()):
                self.stmt_count += 1
                self.cls_name = type(dbg_stmt).__name__
                self.class_counts[self.cls_name] = self.class_counts.get(self.cls_name, 0) + 1
                if isinstance(dbg_stmt, CAssignment):
                    self.assign_count += 1
                    self.lhs = _dynamic_dce_getattr_8616(dbg_stmt, "lhs", None)
                    self.lhs_name = type(self.lhs).__name__
                    self.lhs_counts[self.lhs_name] = self.lhs_counts.get(self.lhs_name, 0) + 1
                    if len(self.lhs_samples) < 6:
                        self.name = ""
                        with contextlib.suppress(Exception):
                            if isinstance(self.lhs, CVariable):
                                self.name = self._var_name(self.lhs)
                            else:
                                self.attrs = [
                                    attr
                                    for attr in iter((
                                        "variable",
                                        "expr",
                                        "expression",
                                        "dirty_expr",
                                        "operand",
                                        "operands",
                                        "cvariable",
                                        "variable_node",
                                    ))
                                    if hasattr(self.lhs, attr)
                                ]
                                self.public = [
                                    attr
                                    for attr in builtins.iter(dir(self.lhs))
                                    if not attr.startswith("_")
                                    and attr
                                    not in {
                                        "c_repr",
                                        "c_repr_chunks",
                                        "c_repr_chunks_annotated",
                                        "c_repr_chunks_with_addr",
                                    }
                                ][:16]
                                self.dirty = _dynamic_dce_getattr_8616(self.lhs, "dirty", None)
                                self.idx = _dynamic_dce_getattr_8616(self.lhs, "idx", None)
                                self.dirty_attrs = [
                                    attr
                                    for attr in builtins.iter(dir(self.dirty))
                                    if not attr.startswith("_")
                                    and attr not in {"copy", "likes", "matches", "replace", "tag"}
                                ][:12]
                                self.name = (
                                    f"attrs={self.attrs} public={self.public} idx={self.idx!r} "
                                    f"dirty={type(self.dirty).__name__} dirty_public={self.dirty_attrs}"
                                )
                        self.lhs_samples.append(f"{self.lhs_name}:{self.name}")
        self.top_classes = ",".join(f"{name}:{count}" for name, count in iter(sorted(self.class_counts.items())[:8]))
        self.top_lhs = ",".join(f"{name}:{count}" for name, count in iter(sorted(self.lhs_counts.items())[:8]))
        print(
            "[optimization] dce_walk "
            f"blocks={self.block_count} stmts={self.stmt_count} assignments={self.assign_count} "
            f"classes={self.top_classes} lhs={self.top_lhs} samples={';'.join(self.lhs_samples)}",
            file=sys.stderr,
            flush=True,
        )
        if os.environ.get("INERTIA_DEBUG_OPTIMIZATION_PATHS", "").strip().lower() in {"1", "true", "yes", "on"}:
            self._dump_assignment_paths_8616(self.root, "root", set())

    def _dce_fixpoint_iteration_8616(self) -> cython.bint:
        """Run one fixed-point DCE sweep; return True when it changed anything."""
        block: object
        self.total_reads, self.block_reads = self._collect_read_counts_by_block(self.root)
        self.loop_backedge_reads = self._collect_loop_backedge_reads_by_block_8616(self.root)
        self.observable_reads = self._collect_observable_read_counts_8616(self.root)
        self.dirty_carrier_reads = self._collect_storage_free_dirty_carrier_read_counts_8616(self.root)
        self.all_dirty_carrier_reads = self._collect_dirty_carrier_read_counts_8616(self.root)
        self.defined_keys = self._collect_defined_keys_8616(self.root)
        self.pass_changed = False
        for block in self._iter_statement_blocks(self.root):
            self.pass_changed = (
                _walk_statements_8616(
                    self.walk_context,
                    block,
                    self.total_reads,
                    self.block_reads,
                    self.loop_backedge_reads,
                    self.defined_keys,
                    self.observable_reads,
                    self.dirty_carrier_reads,
                    self.all_dirty_carrier_reads,
                )
                or self.pass_changed
            )
        self.noop_iteration = prune_explicit_empty_if_else_after_dce_8616(
            tuple(self._iter_statement_blocks(self.root)),
            condition_is_pure=lambda condition: bool(
                self._expr_is_discardable_dead_value_8616(condition)
                or self._expr_is_pure_local_value_8616(condition)
            ),
        )
        self.noop_conditional_stats = self.noop_conditional_stats.merge(self.noop_iteration)
        if not self.noop_iteration.closed:
            raise RuntimeError("DCE no-op conditional evidence did not close")
        self.pass_changed = self.noop_iteration.changed or self.pass_changed
        self.walk_context.changed = self.noop_iteration.changed or self.walk_context.changed
        return bool(self.pass_changed)


    def _debug_completion_dump_8616(self) -> None:
        """Print final DCE counter totals (debug only)."""
        print(
            "[optimization] dce_counters "
            f"dce_candidates={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_candidates', 0) or 0)} "
            f"dce_deleted={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_deleted', 0) or 0)} "
            f"dce_keep_live_use={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_keep_live_use', 0) or 0)} "
            f"dce_keep_side_effect={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_keep_side_effect', 0) or 0)} "
            f"dce_keep_protected={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_keep_protected', 0) or 0)} "
            f"dce_keep_observable={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_keep_observable', 0) or 0)} "
            f"dce_keep_unknown={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_keep_unknown', 0) or 0)} "
            f"dce_dirty_value_candidates={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_dirty_value_candidates', 0) or 0)} "
            f"dce_dirty_value_deleted={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_dirty_value_deleted', 0) or 0)} "
            f"dce_dirty_value_refused={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_dirty_value_refused', 0) or 0)} "
            f"dce_dead_memory_read_candidates={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_dead_memory_read_candidates', 0) or 0)} "
            f"dce_dead_memory_read_deleted={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_dead_memory_read_deleted', 0) or 0)} "
            f"dce_dead_memory_read_refused={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_dead_memory_read_refused', 0) or 0)} "
            f"dce_pure_expression_candidates={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_pure_expression_candidates', 0) or 0)} "
            f"dce_pure_expression_deleted={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_pure_expression_deleted', 0) or 0)} "
            f"dce_pure_expression_refused={int(_dynamic_dce_getattr_8616(self.codegen, 'dce_pure_expression_refused', 0) or 0)}",
            file=sys.stderr,
            flush=True,
        )

@cython.ccall
def _dead_code_elimination_8616(codegen: object) -> cython.bint:
    """Eliminate only definitely-dead assignments within each statement block.

    Dynamic boundary: this pass traverses third-party angr structured-C nodes
    and mutable codegen compatibility counters; owned Inertia facts must still
    be narrowed to typed contracts before dot access.
    """
    return bool(_DeadCodeEliminationRun8616(codegen).run_8616())
