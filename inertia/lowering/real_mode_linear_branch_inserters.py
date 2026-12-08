# cython: language_level=3, infer_types=True
"""Inserters of materialized stack moves at conditional branches and guarded bodies.

Layer: Types/Lowering.
Responsibility: insert materialized moves at conditional branches, guarded body starts and do-while
conditions and replace post-call cleanup and signed-idiv artifacts.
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

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_variable import SimMemoryVariable, SimRegisterVariable, SimStackVariable
from capstone.x86_const import X86_GRP_JUMP, X86_GRP_RET, X86_INS_CALL, X86_INS_LCALL, X86_INS_RET, X86_OP_IMM

from .real_mode_linear_call_frame_prunes import (
    _comparable_instruction_addr_8616,
    _instruction_addr_range_in_node_8616,
    _preceding_instruction_addr_in_node_8616,
    _same_instruction_block_8616,
    _signed_idiv_insert_statement_addr_8616,
    _statement_instruction_addr_8616,
)
from .real_mode_linear_contracts import (
    AngrProjectValue,
    DirectStackMoveArtifactReplacementKind8616,
    DirectStackMoveFact8616,
    StructuredAstValue,
    _boundary_tuple_8616,
    log,
)
from .real_mode_linear_expressions import _iter_structured_c_nodes_8616, _strip_casts_8616
from .real_mode_linear_global_facts import (
    _capstone_insns_for_direct_global_update_8616,
    _dedup_sorted_capstone_insns_by_addr_8616,
    _direct_global_update_blocks_8616,
)
from .real_mode_linear_loop_inserters import _DoWhileBodyStartInserter8616, _node_reads_stack_cvar_8616
from .real_mode_linear_low_half import (
    _same_stack_cvar_8616,
    _signed_idiv_insert_expression_8616,
    _stack_cvar_identity_8616,
)
from .real_mode_linear_stack_cvars import (
    _node_has_instruction_address_8616,
    _rhs_is_signed_idiv_remainder_artifact_8616,
)
from .real_mode_linear_statement_prunes import (
    _direct_call_addr_before_stack_store_8616,
    _insertion_point_has_stack_move_assignment_8616,
    _is_same_stack_move_assignment_8616,
    _removable_tagged_stack_move_assignment_count_8616,
    _remove_duplicate_stack_move_assignments_8616,
    _remove_tagged_stack_move_assignments_8616,
)
from .stack_lowering_from_facts import _canonical_stack_offset_8616


@cython.dataclasses.dataclass
class _SignedIdivArtifactCollector8616:
    """Collect exact signed-remainder artifact assignments with reject counters."""

    root: StructuredAstValue
    dst_cvar: StructuredAstValue
    candidate_stmt_ids: object = field(default_factory=set)
    candidates: object = field(default_factory=list)
    artifact_seen_count: cython.longlong = 0
    artifact_reject_dst_read_count: cython.longlong = 0
    artifact_reject_memory_lhs_count: cython.longlong = 0
    artifact_reject_used_lhs_count: cython.longlong = 0
    artifact_reject_no_lhs_key_count: cython.longlong = 0

    @cython.ccall
    def collect_candidate(self, stmt: StructuredAstValue) -> None:
        """Collect one candidate when its artifact is provably dead."""
        if not isinstance(stmt, structured_c.CAssignment):
            return
        stmt_id = id(stmt)
        if stmt_id in self.candidate_stmt_ids:
            return
        if not _rhs_is_signed_idiv_remainder_artifact_8616(stmt.rhs):
            return
        self.artifact_seen_count += 1
        if _node_reads_stack_cvar_8616(stmt.rhs, self.dst_cvar):
            self.artifact_reject_dst_read_count += 1
            return
        exact = _same_stack_cvar_8616(stmt.lhs, self.dst_cvar)
        if not exact and not self._nonexact_lhs_dead_8616(stmt, stmt_id):
            return
        self.candidate_stmt_ids.add(stmt_id)
        self.candidates.append((stmt, exact))

    @cython.ccall
    def _nonexact_lhs_dead_8616(self, stmt: StructuredAstValue, stmt_id: cython.longlong) -> cython.bint:
        """Return whether a non-exact LHS is provably unused elsewhere."""
        lhs_key: object
        lhs = _strip_casts_8616(stmt.lhs)
        lhs_key = _c_lvalue_key_8616(lhs)
        lhs_variable = lhs.variable if isinstance(lhs, structured_c.CVariable) else None
        if lhs_key is None:
            self.artifact_reject_no_lhs_key_count += 1
            return False
        if isinstance(lhs_variable, SimMemoryVariable) and not isinstance(
            lhs_variable, SimStackVariable
        ):
            self.artifact_reject_memory_lhs_count += 1
            return False
        if _c_node_reads_lvalue_key_8616(self.root, lhs_key, exclude_node_id=stmt_id):
            self.artifact_reject_used_lhs_count += 1
            return False
        return True


def _replace_signed_idiv_remainder_artifact_assignment_8616(
    root: StructuredAstValue,
    dst_cvar: StructuredAstValue,
    replacement_factory: StructuredAstValue,
    *,
    allow_unique_stack_lhs_bridge: cython.bint = False,
) -> DirectStackMoveArtifactReplacementKind8616 | None:
    _exact: object
    node: object
    stmt: object
    collector = _SignedIdivArtifactCollector8616(root=root, dst_cvar=dst_cvar)
    for node in _iter_structured_c_nodes_8616(root):
        collector.collect_candidate(node)

    candidates = collector.candidates
    root._inertia_signed_idiv_artifact_seen_count_8616 = collector.artifact_seen_count
    root._inertia_signed_idiv_artifact_candidate_count_8616 = len(candidates)
    root._inertia_signed_idiv_artifact_exact_candidate_count_8616 = sum(
        1 for candidate in iter(candidates) if candidate[1]
    )
    root._inertia_signed_idiv_artifact_reject_dst_read_count_8616 = (
        collector.artifact_reject_dst_read_count
    )
    root._inertia_signed_idiv_artifact_reject_memory_lhs_count_8616 = (
        collector.artifact_reject_memory_lhs_count
    )
    root._inertia_signed_idiv_artifact_reject_used_lhs_count_8616 = (
        collector.artifact_reject_used_lhs_count
    )
    root._inertia_signed_idiv_artifact_reject_no_lhs_key_count_8616 = (
        collector.artifact_reject_no_lhs_key_count
    )
    exact_candidates = [candidate for candidate in iter(candidates) if candidate[1]]
    if exact_candidates:
        selected = exact_candidates
        decision = DirectStackMoveArtifactReplacementKind8616.EXACT_DESTINATION_STACK_SLOT
    elif allow_unique_stack_lhs_bridge and len(candidates) == 1:
        selected = candidates
        decision = DirectStackMoveArtifactReplacementKind8616.UNIQUE_SIGNED_IDIV_STACK_ARTIFACT
    else:
        root._inertia_signed_idiv_artifact_refusal_8616 = "ambiguous" if len(candidates) > 1 else "no_candidate"
        return None

    changed = False
    for stmt, _exact in selected:
        replacement = replacement_factory(stmt.tags)
        if not isinstance(replacement, structured_c.CAssignment):
            continue
        if _is_same_stack_move_assignment_8616(
            stmt,
            replacement.lhs,
            replacement.rhs,
        ):
            root._inertia_stack_mov_assignment_already_present_8616 = True
            continue
        stmt.lhs = replacement.lhs
        stmt.rhs = replacement.rhs
        stmt.tags = replacement.tags
        changed = True
    return decision if changed else None


@cython.ccall
def _signed_idiv_aux_lhs_live_8616(
    root: StructuredAstValue,
    stmt: StructuredAstValue,
    assignment: StructuredAstValue,
) -> cython.bint:
    """Return whether the artifact assignment LHS is still live elsewhere."""
    lhs_key: object
    lhs = _strip_casts_8616(assignment.lhs)
    lhs_key = _c_lvalue_key_8616(lhs)
    if lhs_key is None:
        return True
    if isinstance(lhs, structured_c.CVariable):
        lhs_variable = lhs.variable
        if isinstance(lhs_variable, SimMemoryVariable) and not isinstance(
            lhs_variable,
            SimStackVariable,
        ):
            return True
    return _c_node_reads_lvalue_key_8616(
        root,
        lhs_key,
        exclude_node_id=id(stmt),
    )


@cython.ccall
def _signed_idiv_aux_is_candidate_8616(
    root: StructuredAstValue,
    stmt: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackMoveFact8616,
    call_addr: cython.longlong,
) -> cython.bint:
    """Return whether a statement is a removable signed-IDIV INSERT artifact."""
    assignment: object
    pair: object
    pair = _signed_idiv_insert_expression_8616(stmt)
    if pair is None:
        return False
    assignment, _expression = pair
    if _signed_idiv_insert_statement_addr_8616(stmt, project, fact, call_addr) is None:
        return False
    if assignment is None:
        return True
    return not _signed_idiv_aux_lhs_live_8616(root, stmt, assignment)


@cython.ccall
def _prune_signed_idiv_auxiliary_insert_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackMoveFact8616,
) -> cython.longlong:
    """Remove one unused INSERT artifact inside a proven signed-IDIV window.

    AIL may emit the widened dividend setup either as an assignment to an
    unread carrier or as a standalone expression whose result is discarded.
    Both forms are removable only inside the exact call-to-remainder-store
    instruction window and only after signed-remainder materialization.
    """
    index: object
    node: object
    stmt: object
    if not isinstance(fact.source_call_ins_addr, int):
        return 0
    candidates: list[tuple[list[StructuredAstValue], cython.longlong]] = []
    call_addr = _comparable_instruction_addr_8616(
        project,
        fact.source_call_ins_addr,
        fact.ins_addr,
    )
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CStatements):
            continue
        for index, stmt in enumerate(node.statements):
            if _signed_idiv_aux_is_candidate_8616(root, stmt, project, fact, call_addr):
                candidates.append((node.statements, index))
    if len(candidates) != 1:
        return 0
    statements, index = candidates[0]
    del statements[index]
    return 1


@cython.ccall
def _dirty_expr_key_8616(node: StructuredAstValue) -> object:
    dirty: object
    expr_idx: object
    value: object
    attr: object
    if node.__class__.__name__ != "CDirtyExpression":
        return None
    dirty = getattr(node, "dirty", None)
    for attr in ("varid", "idx", "oident"):
        value = getattr(dirty, attr, None)
        if isinstance(value, (int, str)):
            return (f"dirty_{attr}", value)
    expr_idx = getattr(node, "idx", None)
    if isinstance(expr_idx, (int, str)):
        return ("dirty_expr", expr_idx)
    return None


@cython.ccall
def _c_lvalue_key_8616(node: StructuredAstValue) -> object:
    name: object
    node = _strip_casts_8616(node)
    if isinstance(node, structured_c.CVariable):
        variable = node.variable
        if isinstance(variable, SimStackVariable):
            offset = _canonical_stack_offset_8616(variable.offset)
            if isinstance(offset, int):
                return ("stack", offset)
            return None
        if isinstance(variable, SimMemoryVariable):
            addr = variable.addr
            if isinstance(addr, int):
                return ("memory", addr)
            return None
        if isinstance(variable, SimRegisterVariable):
            name = variable.name
            if isinstance(name, str) and name:
                return ("register", name)
            reg = variable.reg
            if isinstance(reg, int):
                return ("register_offset", reg)
        name = getattr(variable, "name", None)
        if isinstance(name, str) and name:
            return ("variable_name", name)
        return ("variable", id(variable))
    return _dirty_expr_key_8616(node)


_LVALUE_KEY_CHILD_ATTRS_8616 = (
    "rhs",
    "operand",
    "expr",
    "condition",
    "cond",
    "iftrue",
    "iffalse",
    "initializer",
    "init",
    "iterator",
    "iteration",
    "body",
    "else_node",
    "statements",
    "args",
    "operands",
)


def _scan_lvalue_key_value_8616(
    value: StructuredAstValue,
    key: object,
    seen: object,
    exclude_node_id: int | None,
) -> cython.bint:
    """Scan a child attribute value for an lvalue-key read."""
    if isinstance(value, (list, tuple)):
        return any(
            _scan_lvalue_key_value_8616(item, key, seen, exclude_node_id) for item in builtins.iter(tuple(value))
        )
    return _c_node_reads_lvalue_key_8616(value, key, seen=seen, exclude_node_id=exclude_node_id)


@cython.ccall
def _lvalue_key_attrs_read_8616(
    node: StructuredAstValue,
    key: object,
    seen: object,
    exclude_node_id: int | None,
) -> cython.bint:
    """Scan the lvalue-reader child attributes for a key read."""
    value: object
    attr: object
    for attr in _LVALUE_KEY_CHILD_ATTRS_8616:
        value = getattr(node, attr, None)
        if _scan_lvalue_key_value_8616(value, key, seen, exclude_node_id):
            return True
    return False


@cython.ccall
def _lvalue_key_pairs_read_8616(
    node: StructuredAstValue,
    key: object,
    seen: object,
    exclude_node_id: int | None,
) -> cython.bint:
    """Scan condition/body pairs for an lvalue-key read."""
    pairs: object
    body: object
    condition: object
    pairs = getattr(node, "condition_and_nodes", None)
    if not pairs:
        return False
    for condition, body in tuple(pairs):
        if _c_node_reads_lvalue_key_8616(
            condition,
            key,
            seen=seen,
            exclude_node_id=exclude_node_id,
        ):
            return True
        if _c_node_reads_lvalue_key_8616(
            body,
            key,
            seen=seen,
            exclude_node_id=exclude_node_id,
        ):
            return True
    return False


@cython.ccall
def _c_node_reads_lvalue_key_8616(
    node: object,
    key: object,
    *,
    seen: object = None,
    exclude_node_id: int | None = None,
) -> cython.bint:
    if node is None:
        return False
    if seen is None:
        seen = set()
    node_id = id(node)
    if isinstance(exclude_node_id, int) and node_id == exclude_node_id:
        return False
    if node_id in seen:
        return False
    seen.add(node_id)
    if isinstance(node, structured_c.CVariable) and operator.eq(_c_lvalue_key_8616(node), key):
        return True
    if operator.eq(_dirty_expr_key_8616(node), key):
        return True
    if not type(node).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
        return False
    if _lvalue_key_attrs_read_8616(node, key, seen, exclude_node_id):
        return True
    return _lvalue_key_pairs_read_8616(node, key, seen, exclude_node_id)


@cython.ccall
def _rhs_is_pure_register_artifact_expr_8616(rhs: StructuredAstValue) -> cython.bint:
    node: object
    for node in _iter_structured_c_nodes_8616(rhs):
        if isinstance(node, structured_c.CFunctionCall):
            return False
        if isinstance(node, structured_c.CUnaryOp) and getattr(node, "op", None) == "Dereference":
            return False
        if isinstance(node, structured_c.CVariable) and isinstance(getattr(node, "variable", None), SimMemoryVariable):
            return False
    return True


def _assignment_is_disposable_call_cleanup_artifact_8616(
    stmt: StructuredAstValue, following_statements: object
) -> cython.bint:
    lhs_key: object
    if not isinstance(stmt, structured_c.CAssignment):
        return False
    lhs = _strip_casts_8616(stmt.lhs)
    if isinstance(lhs, structured_c.CVariable) and isinstance(
        getattr(lhs, "variable", None),
        (SimStackVariable, SimMemoryVariable),
    ):
        return False
    lhs_key = _c_lvalue_key_8616(lhs)
    if lhs_key is None:
        return False
    rhs = stmt.rhs
    if not _rhs_is_pure_register_artifact_expr_8616(rhs):
        return False
    return not any(_c_node_reads_lvalue_key_8616(candidate, lhs_key) for candidate in iter(following_statements))


@cython.dataclasses.dataclass
class _PostCallCleanupReplacer8616:
    """Replace the best disposable call-cleanup artifact before a stack move."""

    root: StructuredAstValue
    project: StructuredAstValue
    function: StructuredAstValue
    ins_addr: StructuredAstValue
    seen: StructuredAstValue
    best: StructuredAstValue = None

    @cython.ccall
    def visit(self, node: object, depth: cython.longlong) -> None:
        """Find the nearest disposable cleanup artifact in the same block."""
        statements: object
        if node is None or id(node) in self.seen:
            return
        self.seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            self._visit_statements_8616(statements, depth)
        self._visit_control_links_8616(node, depth)

    @cython.ccall
    def _cleanup_candidate_addr_8616(
        self,
        stmt: StructuredAstValue,
        statements: object,
        index: cython.longlong,
    ) -> int | None:
        """Return the statement address when it is a disposable artifact."""
        stmt_addr = _statement_instruction_addr_8616(stmt, self.project, self.ins_addr)
        if not isinstance(stmt_addr, int) or not (stmt_addr < self.ins_addr):
            return None
        if not _same_instruction_block_8616(self.project, self.function, stmt_addr, self.ins_addr):
            return None
        if (
            _direct_call_addr_before_stack_store_8616(
                self.project, self.function, stmt_addr, self.ins_addr
            )
            is None
        ):
            return None
        following = tuple(statements[index + 1 :])
        if not _assignment_is_disposable_call_cleanup_artifact_8616(stmt, following):
            return None
        return stmt_addr

    @cython.ccall
    def _visit_statements_8616(self, statements: object, depth: cython.longlong) -> None:
        """Score each cleanup-artifact candidate and recurse."""
        stmt_addr: object
        index: object
        stmt: object
        for index, stmt in enumerate(tuple(statements)):
            stmt_addr = self._cleanup_candidate_addr_8616(stmt, statements, index)
            if stmt_addr is not None and (
                self.best is None
                or stmt_addr > self.best[0]
                or (operator.eq(stmt_addr, self.best[0]) and depth > self.best[1])
            ):
                self.best = (stmt_addr, depth, statements, index)
            self.visit(stmt, depth + 1)

    @cython.ccall
    def _visit_control_links_8616(self, node: StructuredAstValue, depth: cython.longlong) -> None:
        """Recurse into loop bodies, else branches, and condition/body pairs."""
        child: object
        pairs: object
        _condition: object
        attr: object
        body: object
        for attr in ("body", "else_node", "initializer", "iterator", "iteration"):
            child = getattr(node, attr, None)
            if child is not None:
                self.visit(child, depth + 1)
        pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                self.visit(body, depth + 1)


@cython.ccall
def _replace_post_call_cleanup_artifact_before_stack_move_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    function: StructuredAstValue,
    ins_addr: cython.longlong,
    assignment: StructuredAstValue,
) -> cython.bint:
    dst_cvar: object
    source_expr: object
    replacer = _PostCallCleanupReplacer8616(
        root=root,
        project=project,
        function=function,
        ins_addr=ins_addr,
        seen=set(),
    )
    replacer.visit(root, 0)
    if replacer.best is None:
        return False
    _stmt_addr, _depth, statements, index = replacer.best
    dst_cvar = getattr(assignment, "lhs", None)
    source_expr = getattr(assignment, "rhs", None)
    if _insertion_point_has_stack_move_assignment_8616(statements, index, dst_cvar, source_expr):
        root._inertia_stack_mov_assignment_already_present_8616 = True
        return False
    if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
        log.warning(
            "[direct-stack-mov-replace-cleanup] replace cleanup ins=%#x artifact=%#x dst=%s source=%s",
            ins_addr,
            _stmt_addr,
            _stack_cvar_identity_8616(dst_cvar),
            _stack_cvar_identity_8616(source_expr),
        )
    statements[index] = assignment
    return True


@cython.dataclasses.dataclass
class _DoWhileConditionInserter8616:
    """Insert a stack move before a proven do-while condition."""

    root: StructuredAstValue
    project: StructuredAstValue
    ins_addr: StructuredAstValue
    assignment: StructuredAstValue
    dst_cvar: StructuredAstValue
    source_expr: StructuredAstValue
    seen: StructuredAstValue

    @cython.ccall
    def visit(self, node: object) -> cython.bint:
        """Walk the tree, appending at a matching do-while body tail."""
        result: object
        if node is None or id(node) in self.seen:
            return False
        self.seen.add(id(node))
        result = self._try_do_while_append_8616(node)
        if result is not None:
            return result
        return self._visit_children_8616(node)

    @cython.ccall
    def _try_do_while_append_8616(self, node: StructuredAstValue) -> bool | None:
        """Append to the body when the update sits between body and condition."""
        body: object
        body_range: object
        body_statements: object
        condition: object
        condition_range: object
        body = getattr(node, "body", None)
        condition = getattr(node, "condition", None)
        if not (
            body is not None
            and condition is not None
            and node.__class__.__name__ == "CDoWhileLoop"
        ):
            return None
        body_range = _instruction_addr_range_in_node_8616(body, self.project, self.ins_addr, set())
        condition_range = _instruction_addr_range_in_node_8616(
            condition, self.project, self.ins_addr, set()
        )
        body_statements = getattr(body, "statements", None)
        if not (
            body_range is not None
            and condition_range is not None
            and isinstance(body_statements, list)
            and body_range[1] < self.ins_addr < condition_range[0]
        ):
            return None
        if _insertion_point_has_stack_move_assignment_8616(
            body_statements,
            len(body_statements),
            self.dst_cvar,
            self.source_expr,
        ):
            self.root._inertia_stack_mov_assignment_already_present_8616 = True
            return False
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                "[direct-stack-mov-insert-do-condition] insert ins=%#x body_max=%#x "
                "cond_min=%#x dst=%s source=%s",
                self.ins_addr,
                body_range[1],
                condition_range[0],
                _stack_cvar_identity_8616(self.dst_cvar),
                _stack_cvar_identity_8616(self.source_expr),
            )
        body_statements.append(self.assignment)
        return True

    @cython.ccall
    def _visit_children_8616(self, node: StructuredAstValue) -> cython.bint:
        """Recurse into statements, loop bodies, else branches, and pairs."""
        child: object
        pairs: object
        statements: object
        _condition: object
        attr: object
        body: object
        stmt: object
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            for stmt in tuple(statements):
                if self.visit(stmt):
                    return True
        for attr in ("body", "else_node", "initializer", "iterator", "iteration"):
            with contextlib.suppress(Exception):
                child = getattr(node, attr, None)
            if child is not None and self.visit(child):
                return True
        pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                if self.visit(body):
                    return True
        return False


@cython.ccall
def _insert_before_do_while_condition_8616(
    root: StructuredAstValue, project: AngrProjectValue, ins_addr: cython.longlong, assignment: StructuredAstValue
) -> cython.bint:
    inserter = _DoWhileConditionInserter8616(
        root=root,
        project=project,
        ins_addr=ins_addr,
        assignment=assignment,
        dst_cvar=getattr(assignment, "lhs", None),
        source_expr=getattr(assignment, "rhs", None),
        seen=set(),
    )
    return inserter.visit(root)


@cython.dataclasses.dataclass
class _GuardedBodyStartInserter8616:
    """Insert a stack move at a proven guarded-body start for the target."""

    root: StructuredAstValue
    project: StructuredAstValue
    ins_addr: StructuredAstValue
    assignment: StructuredAstValue
    dst_cvar: StructuredAstValue
    source_expr: StructuredAstValue
    seen: StructuredAstValue

    @cython.ccall
    def visit(self, node: object) -> cython.bint:
        """Walk the tree, inserting at a proven guarded body start."""
        result: object
        if node is None or id(node) in self.seen:
            return False
        self.seen.add(id(node))
        result = self._visit_pairs_8616(node)
        if result is not None:
            return result
        return self._visit_children_8616(node)

    @cython.ccall
    def _visit_pairs_8616(self, node: StructuredAstValue) -> bool | None:
        """Try each condition/body pair; None means fall through to children."""
        pairs: object
        result: object
        body: object
        condition: object
        pairs = getattr(node, "condition_and_nodes", None)
        if not pairs:
            return None
        for condition, body in tuple(pairs):
            result = self._try_guarded_pair_8616(condition, body)
            if result is not None:
                return result
        return None

    @cython.ccall
    def _guard_match_8616(
        self,
        condition: StructuredAstValue,
        body_statements: StructuredAstValue,
        condition_range: object,
        body_range: object,
    ) -> cython.bint:
        """Return whether the guarded body range covers the target update."""
        if not isinstance(body_statements, list) or body_range is None:
            return False
        range_match = (
            condition_range is not None and condition_range[1] < int(self.ins_addr) < body_range[0]
        ) or (
            condition_range is None and int(self.ins_addr) <= body_range[0] <= int(self.ins_addr) + 0x10
        )
        if not range_match:
            return False
        return _node_reads_stack_cvar_8616(condition, self.dst_cvar)

    @cython.ccall
    def _try_guarded_pair_8616(
        self,
        condition: StructuredAstValue,
        body: StructuredAstValue,
    ) -> bool | None:
        """Insert at a matching guarded body start or recurse into the body."""
        body_range: object
        body_statements: object
        condition_range: object
        body_statements = getattr(body, "statements", None)
        condition_range = _instruction_addr_range_in_node_8616(condition, self.project, self.ins_addr, set())
        body_range = _instruction_addr_range_in_node_8616(body, self.project, self.ins_addr, set())
        if not self._guard_match_8616(condition, body_statements, condition_range, body_range):
            return True if self.visit(body) else None
        assert isinstance(body_statements, list) and body_range is not None
        if _insertion_point_has_stack_move_assignment_8616(
            body_statements, 0, self.dst_cvar, self.source_expr
        ):
            self.root._inertia_stack_mov_assignment_already_present_8616 = True
            return False
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                "[direct-stack-mov-insert-if-body-start] insert ins=%#x cond_max=%#x "
                "body_min=%#x dst=%s source=%s",
                self.ins_addr,
                condition_range[1] if condition_range is not None else -1,
                body_range[0],
                _stack_cvar_identity_8616(self.dst_cvar),
                _stack_cvar_identity_8616(self.source_expr),
            )
        body_statements.insert(0, self.assignment)
        return True

    @cython.ccall
    def _visit_children_8616(self, node: StructuredAstValue) -> cython.bint:
        """Recurse into statements, loop bodies, and else branches."""
        child: object
        statements: object
        attr: object
        stmt: object
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            for stmt in tuple(statements):
                if self.visit(stmt):
                    return True
        for attr in ("body", "else_node", "initializer", "iterator", "iteration"):
            with contextlib.suppress(Exception):
                child = getattr(node, attr, None)
            if child is not None and self.visit(child):
                return True
        return False


@cython.ccall
def _insert_at_guarded_body_start_for_target_stack_move_8616(
    root: StructuredAstValue, project: AngrProjectValue, ins_addr: cython.longlong, assignment: StructuredAstValue
) -> cython.bint:
    inserter = _GuardedBodyStartInserter8616(
        root=root,
        project=project,
        ins_addr=ins_addr,
        assignment=assignment,
        dst_cvar=getattr(assignment, "lhs", None),
        source_expr=getattr(assignment, "rhs", None),
        seen=set(),
    )
    return inserter.visit(root)


@cython.ccall
def _is_conditional_jcc_insn_8616(insn: StructuredAstValue) -> cython.bint:
    """Check for a conditional jump mnemonic (not jmp)."""
    mnemonic = str(getattr(insn, "mnemonic", "") or "").lower()
    return mnemonic.startswith("j") and mnemonic != "jmp"


def _jcc_branch_indexes_8616(insns: object, jcc_addr: cython.longlong) -> tuple[cython.longlong, ...]:
    """Find instruction indexes that could carry the requested jcc address."""
    return tuple(
        index
        for index, wrapper in builtins.iter(enumerate(insns))
        if (
            isinstance(getattr(getattr(wrapper, "insn", wrapper), "address", None), int)
            and abs(int(getattr(wrapper, "insn", wrapper).address) - jcc_addr) <= 8
            and _is_conditional_jcc_insn_8616(getattr(wrapper, "insn", wrapper))
        )
    )


@cython.ccall
def _single_imm_operand_8616(insn: StructuredAstValue) -> int | None:
    """Return the immediate of a single-operand instruction, or None."""
    imm: object
    operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
    if len(operands) != 1 or operator.ne(getattr(operands[0], "type", None), X86_OP_IMM):
        return None
    imm = getattr(operands[0], "imm", None)
    return imm if isinstance(imm, int) else None


@cython.ccall
def _jcc_merge_addr_8616(insns: object, index: cython.longlong, else_start: cython.longlong) -> int | None:
    """Scan past else_start for the first unconditional-jump merge target."""
    candidate: object
    candidate_addr: object
    target: object
    candidate_wrapper: object
    for candidate_wrapper in insns[index + 2 :]:
        candidate = getattr(candidate_wrapper, "insn", candidate_wrapper)
        candidate_addr = getattr(candidate, "address", None)
        if not isinstance(candidate_addr, int):
            continue
        if candidate_addr >= else_start:
            break
        if str(getattr(candidate, "mnemonic", "") or "").lower() != "jmp":
            continue
        target = _single_imm_operand_8616(candidate)
        if target is not None:
            return target
    return None


def _conditional_branch_ranges_for_jcc_8616(
    project: StructuredAstValue, function: object, jcc_addr: cython.longlong
) -> object:
    insn: object
    next_insn: object
    index: object
    blocks = tuple(_direct_global_update_blocks_8616(project, function)) if function is not None else ()
    insns = _dedup_sorted_capstone_insns_by_addr_8616(
        wrapper for block in iter(blocks) for wrapper in builtins.iter(_capstone_insns_for_direct_global_update_8616(project, block))
    )
    jcc_indexes = _jcc_branch_indexes_8616(insns, jcc_addr)
    if len(jcc_indexes) != 1:
        return None
    for index in jcc_indexes:
        insn = getattr(insns[index], "insn", insns[index])
        if not _is_conditional_jcc_insn_8616(insn):
            return None
        then_start = _single_imm_operand_8616(insn)
        if not isinstance(then_start, int) or index + 1 >= len(insns):
            return None
        next_insn = getattr(insns[index + 1], "insn", insns[index + 1])
        if str(getattr(next_insn, "mnemonic", "") or "").lower() != "jmp":
            return None
        else_start = _single_imm_operand_8616(next_insn)
        if not isinstance(else_start, int):
            return None
        merge_addr = _jcc_merge_addr_8616(insns, index, else_start)
        return then_start, else_start, merge_addr
    return None


@cython.dataclasses.dataclass
class _CondBranchMoveInserter8616:
    """Insert a decoded stack move into the innermost CFG-proven branch."""

    root: StructuredAstValue
    project: StructuredAstValue
    function: StructuredAstValue
    ins_addr: StructuredAstValue
    assignment: StructuredAstValue
    dst_cvar: StructuredAstValue
    source_expr: StructuredAstValue
    relocate_tagged_assignment: StructuredAstValue
    seen: StructuredAstValue

    @cython.ccall
    def _maybe_insert_8616(self, branch: StructuredAstValue, statements: object) -> cython.bint:
        """Insert at branch start unless the same assignment is already present."""
        if self.relocate_tagged_assignment and not self._relocate_tagged_8616(branch, statements):
            return False
        if _insertion_point_has_stack_move_assignment_8616(
            statements, 0, self.dst_cvar, self.source_expr
        ):
            self.root._inertia_stack_mov_assignment_already_present_8616 = True
            return False
        statements.insert(0, self.assignment)
        if self.relocate_tagged_assignment:
            _remove_duplicate_stack_move_assignments_8616(
                self.root,
                self.project,
                self.ins_addr,
                self.dst_cvar,
                self.source_expr,
                self.assignment,
            )
        return True

    @cython.ccall
    def _relocate_tagged_8616(self, branch: StructuredAstValue, statements: object) -> cython.bint:
        """Remove the unique tagged copy so the branch insert relocates it."""
        tagged_count = _removable_tagged_stack_move_assignment_count_8616(
            self.root,
            self.project,
            self.ins_addr,
            self.dst_cvar,
            self.source_expr,
        )
        branch_tagged_count = _removable_tagged_stack_move_assignment_count_8616(
            branch,
            self.project,
            self.ins_addr,
            self.dst_cvar,
            self.source_expr,
        )
        if tagged_count != 1:
            return False
        first_statement_is_exact = bool(
            statements
            and isinstance(statements[0], structured_c.CAssignment)
            and _is_same_stack_move_assignment_8616(
                statements[0],
                self.dst_cvar,
                self.source_expr,
            )
            and _node_has_instruction_address_8616(
                statements[0],
                self.project,
                self.ins_addr,
            )
        )
        if branch_tagged_count == tagged_count and first_statement_is_exact:
            self.root._inertia_stack_mov_assignment_already_present_8616 = True
            return False
        removed = _remove_tagged_stack_move_assignments_8616(
            self.root,
            self.project,
            self.ins_addr,
            self.dst_cvar,
            self.source_expr,
        )
        if removed != tagged_count:
            raise AssertionError("tagged branch stack-move count changed during relocation")
        return True

    @cython.ccall
    def visit(self, node: object) -> cython.bint:
        """Walk conditionals and insert into the machine-proven branch range."""
        if node is None or id(node) in self.seen:
            return False
        self.seen.add(id(node))
        if self._visit_conditional_pairs_8616(node):
            return True
        return self._visit_children_8616(node)

    @cython.ccall
    def _visit_conditional_pairs_8616(self, node: StructuredAstValue) -> cython.bint:
        """Handle each condition/body pair of a conditional node."""
        pairs: object
        body: object
        condition: object
        pairs = getattr(node, "condition_and_nodes", None)
        if not pairs:
            return False
        for condition, body in tuple(pairs):
            if self._visit_branch_pair_8616(node, condition, body):
                return True
        return False

    @cython.ccall
    def _branch_target_8616(
        self,
        node: StructuredAstValue,
        body: StructuredAstValue,
        then_start: cython.longlong,
        else_start: cython.longlong,
        merge_addr: object,
    ) -> object:
        """Pick the proven branch arm containing this instruction."""
        body_statements: object
        else_node: object
        else_statements: object
        body_statements = getattr(body, "statements", None)
        else_node = getattr(node, "else_node", None)
        else_statements = getattr(else_node, "statements", None)
        if isinstance(body_statements, list) and then_start <= int(self.ins_addr) < else_start:
            return body, body_statements
        if (
            isinstance(else_statements, list)
            and else_start <= int(self.ins_addr)
            and (merge_addr is None or int(self.ins_addr) < merge_addr)
        ):
            return else_node, else_statements
        return None

    @cython.ccall
    def _visit_branch_pair_8616(
        self,
        node: StructuredAstValue,
        condition: StructuredAstValue,
        body: StructuredAstValue,
    ) -> cython.bint:
        """Resolve the jcc range for one pair and insert into its target arm."""
        ranges: object
        target: object
        jcc_addr = _preceding_instruction_addr_in_node_8616(condition, self.project, self.ins_addr, set())
        if not isinstance(jcc_addr, int):
            return False
        ranges = _conditional_branch_ranges_for_jcc_8616(self.project, self.function, jcc_addr)
        if ranges is None:
            return False
        then_start, else_start, merge_addr = ranges
        target = self._branch_target_8616(node, body, then_start, else_start, merge_addr)
        if target is not None:
            target_node, target_statements = target
            if self.visit(target_node):
                return True
            return self._maybe_insert_8616(target_node, target_statements)
        if self.visit(body):
            return True
        return self.visit(getattr(node, "else_node", None))

    @cython.ccall
    def _visit_children_8616(self, node: StructuredAstValue) -> cython.bint:
        """Recurse into statements, loop bodies, and else branches."""
        child: object
        statements: object
        attr: object
        stmt: object
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            for stmt in tuple(statements):
                if self.visit(stmt):
                    return True
        for attr in ("body", "else_node", "initializer", "iterator", "iteration"):
            child = getattr(node, attr, None)
            if child is not None and self.visit(child):
                return True
        return False


@cython.ccall
def _insert_into_conditional_branch_for_direct_stack_move_8616(
    root: StructuredAstValue,
    project: StructuredAstValue,
    function: StructuredAstValue,
    ins_addr: cython.longlong,
    assignment: StructuredAstValue,
    *,
    relocate_tagged_assignment: cython.bint = False,
) -> cython.bint:
    """Insert a decoded stack move into the innermost CFG-proven branch."""
    inserter = _CondBranchMoveInserter8616(
        root=root,
        project=project,
        function=function,
        ins_addr=ins_addr,
        assignment=assignment,
        dst_cvar=getattr(assignment, "lhs", None),
        source_expr=getattr(assignment, "rhs", None),
        relocate_tagged_assignment=relocate_tagged_assignment,
        seen=set(),
    )
    return inserter.visit(root)


def _sequence_has_control_flow_8616(sequence: object) -> cython.bint:
    """Check whether a candidate sequence contains a control-flow instruction."""
    return any(
        X86_GRP_JUMP in frozenset(getattr(item, "groups", ()) or ())
        or X86_GRP_RET in frozenset(getattr(item, "groups", ()) or ())
        or getattr(item, "id", None) in {X86_INS_CALL, X86_INS_LCALL, X86_INS_RET}
        for item in iter(sequence)
    )


@cython.ccall
def _sequence_starts_in_block_8616(
    block_insns: object,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    sequence_starts: object,
) -> None:
    """Record backward-reachable sequence starts for one block."""
    tagged_addr: object
    comparable_addr: object
    fact_index: object
    insn: object
    comparable_addrs_list: list[int | None] = []
    for insn in block_insns:
        tagged_addr = getattr(insn, "address", None)
        comparable_addrs_list.append(
            _comparable_instruction_addr_8616(project, tagged_addr, ins_addr)
            if isinstance(tagged_addr, int)
            else None
        )
    comparable_addrs = tuple(comparable_addrs_list)
    for fact_index, comparable_addr in enumerate(comparable_addrs):
        if operator.ne(comparable_addr, int(ins_addr)):
            continue
        sequence_starts.add(int(ins_addr))
        for start_index in range(fact_index - 1, -1, -1):
            start_addr = comparable_addrs[start_index]
            if not isinstance(start_addr, int) or int(ins_addr) - start_addr > 16:
                break
            sequence = block_insns[start_index : fact_index + 1]
            if _sequence_has_control_flow_8616(sequence):
                break
            sequence_starts.add(start_addr)


@cython.ccall
def _loopback_edge_for_jump_8616(
    insn: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    sequence_starts: object,
) -> object:
    """Return the proven (sequence entry, backedge jump) edge for one jump."""
    jump_addr: object
    target: object
    jump_addr = getattr(insn, "address", None)
    operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
    if not isinstance(jump_addr, int) or len(operands) != 1:
        return None
    operand = operands[0]
    target = getattr(operand, "imm", None)
    if operator.ne(int(getattr(operand, "type", -1)), X86_OP_IMM) or not isinstance(target, int):
        return None
    comparable_jump = _comparable_instruction_addr_8616(project, jump_addr, ins_addr)
    comparable_target = _comparable_instruction_addr_8616(project, target, ins_addr)
    if (
        comparable_target in sequence_starts
        and isinstance(comparable_jump, int)
        and comparable_jump > int(ins_addr)
    ):
        return comparable_target, comparable_jump
    return None


def _instruction_sequence_loopback_edges_8616(
    function: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
) -> object:
    """Return proven ``(sequence entry, backedge jump)`` pairs for an instruction fact."""
    capstone: object
    edge: object
    block: object
    insn: object
    sequence_starts: set[cython.longlong] = set()
    jump_insns: list[StructuredAstValue] = []
    for block in _boundary_tuple_8616(getattr(function, "blocks", ()) or ()):
        capstone = getattr(block, "capstone", None)
        block_insns = tuple(
            getattr(wrapped, "insn", wrapped)
            for wrapped in builtins.iter(_boundary_tuple_8616(getattr(capstone, "insns", ()) or ()))
        )
        _sequence_starts_in_block_8616(block_insns, project, ins_addr, sequence_starts)
        for insn in block_insns:
            if X86_GRP_JUMP not in frozenset(getattr(insn, "groups", ()) or ()):
                continue
            jump_insns.append(insn)
    edges: list[tuple[cython.longlong, cython.longlong]] = []
    for insn in jump_insns:
        edge = _loopback_edge_for_jump_8616(insn, project, ins_addr, sequence_starts)
        if edge is not None:
            edges.append(edge)
    proven_edges = tuple(dict.fromkeys(edges))
    if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
        log.warning(
            "[direct-stack-move-loopback] ins=%#x sequence_starts=%r edges=%r",
            ins_addr,
            tuple(sorted(sequence_starts)),
            proven_edges,
        )
    return proven_edges


@cython.ccall
def _function_backward_jump_edges_8616(
    function: StructuredAstValue,
    project: AngrProjectValue,
    reference_addr: cython.longlong,
) -> tuple[tuple[cython.longlong, cython.longlong], ...]:
    """Return immediate backward-jump edges in coordinates comparable to a fact address."""
    capstone: object
    insn: object
    jump_addr: object
    target: object
    block: object
    wrapped: object
    edges: list[tuple[cython.longlong, cython.longlong]] = []
    for block in _boundary_tuple_8616(getattr(function, "blocks", ()) or ()):
        capstone = getattr(block, "capstone", None)
        for wrapped in _boundary_tuple_8616(getattr(capstone, "insns", ()) or ()):
            insn = getattr(wrapped, "insn", wrapped)
            if X86_GRP_JUMP not in frozenset(getattr(insn, "groups", ()) or ()):
                continue
            jump_addr = getattr(insn, "address", None)
            operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
            if not isinstance(jump_addr, int) or len(operands) != 1:
                continue
            operand = operands[0]
            target = getattr(operand, "imm", None)
            if operator.ne(int(getattr(operand, "type", -1)), X86_OP_IMM) or not isinstance(target, int):
                continue
            comparable_jump = _comparable_instruction_addr_8616(project, jump_addr, reference_addr)
            comparable_target = _comparable_instruction_addr_8616(project, target, reference_addr)
            if (
                isinstance(comparable_jump, int)
                and isinstance(comparable_target, int)
                and comparable_target < comparable_jump
            ):
                edges.append((comparable_target, comparable_jump))
    return tuple(dict.fromkeys(edges))


@cython.ccall
def _function_has_loopback_to_instruction_8616(
    function: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
) -> cython.bint:
    """Return whether binary control flow repeats a straight-line sequence ending at a fact."""
    return bool(_instruction_sequence_loopback_edges_8616(function, project, ins_addr))


@cython.ccall
def _insert_at_do_while_body_start_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    function: StructuredAstValue,
    ins_addr: cython.longlong,
    assignment: StructuredAstValue,
    *,
    proven_loopback_edges: object = (),
) -> cython.bint:
    """Insert a proven loop-entry move when a binary backedge repeats it."""
    dst_cvar: object
    dst_cvar = getattr(assignment, "lhs", None)
    if not proven_loopback_edges:
        proven_loopback_edges = _instruction_sequence_loopback_edges_8616(
            function,
            project,
            ins_addr,
        )
    if not proven_loopback_edges:
        return False
    inserter = _DoWhileBodyStartInserter8616(
        root=root,
        project=project,
        ins_addr=ins_addr,
        assignment=assignment,
        dst_cvar=dst_cvar,
        source_expr=getattr(assignment, "rhs", None),
        proven_loopback_edges=proven_loopback_edges,
        condition_reading_do_loop_ids=frozenset(),
        rendered_do_loop_ids=set(),
        rendered_seen=set(),
        seen=set(),
    )
    inserter.collect_rendered_do_loops(root)
    inserter.condition_reading_do_loop_ids = frozenset(inserter.rendered_do_loop_ids)
    return inserter.visit(root)
