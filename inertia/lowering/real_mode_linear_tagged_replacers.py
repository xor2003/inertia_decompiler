# cython: language_level=3, infer_types=True
"""Replacers of tagged call, assignment, reload and statement nodes.

Layer: Types/Lowering.
Responsibility: replace tagged structured-C nodes with the materialized stack move surfaces and rewrite
proven loop iterators.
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
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_variable import SimStackVariable

from inertia.pipeline.structured_ast_query_index import StructuredAstQueryIndex8616, TaggedAssignmentAddressIndex8616

from .call_return_stack_bindings import preserve_word_call_carrier_8616
from .real_mode_linear_contracts import (
    AngrProjectValue,
    DirectStackMoveFact8616,
    DirectStackMoveSourceKind8616,
    DirectStackReloadFact8616,
    DirectStackUpdateFact8616,
    StructuredAstValue,
    StructuredCodegenValue,
    _DirectStackReloadPlacement8616,
    log,
)
from .real_mode_linear_expressions import _iter_structured_c_nodes_8616, _strip_casts_8616
from .real_mode_linear_low_half import (
    _is_control_statement_8616,
    _is_same_stack_update_assignment_8616,
    _same_stack_cvar_8616,
    _same_stack_low_half_cvar_8616,
    _same_stack_move_rhs_8616,
    _stack_cvar_identity_8616,
)
from .real_mode_linear_mov_evidence import _callee_name_for_direct_stack_move_8616
from .real_mode_linear_mov_exprs import _direct_stack_move_assignment_8616, _direct_stack_move_source_expr_8616
from .real_mode_linear_stack_cvars import (
    _candidate_ins_addrs_8616,
    _expr_contains_function_call_8616,
    _function_call_name_8616,
    _function_call_target_addr_8616,
    _function_call_target_matches_8616,
    _node_has_instruction_address_8616,
    _rendered_stack_update_assignment_ids_8616,
)
from .real_mode_linear_statement_prunes import (
    _insertion_point_has_stack_move_assignment_8616,
    _is_same_stack_move_assignment_8616,
    _is_same_stack_move_assignment_surface_8616,
    _remove_duplicate_stack_move_assignments_8616,
    _StatementListPruner8616,
)
from .register_variable_identity import register_cvar_name_8616 as _cvar_register_name_8616
from .stack_lowering_from_facts import _canonical_stack_offset_8616


@cython.ccall
def _has_existing_stack_update_assignment_8616(
    root: StructuredAstValue,
    project: StructuredAstValue,
    fact: DirectStackUpdateFact8616,
    cvar: StructuredAstValue,
    source_expr: StructuredAstValue,
    *,
    expected_semantic_count: cython.longlong,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> cython.bint:
    """Return whether structured C has an exact update or the proven group count."""
    node: object
    matching_assignment_ids: set[cython.longlong] = set()
    tagged_destination_ids: set[cython.longlong] = set()
    tagged_match = False
    if query_index is not None:
        query_index.require_root(root)
    nodes = (
        query_index.nodes
        if query_index is not None
        else tuple(_iter_structured_c_nodes_8616(root))
    )
    rendered_assignment_ids = _rendered_stack_update_assignment_ids_8616(nodes)
    for node in nodes:
        if (
            isinstance(node, structured_c.CAssignment)
            and operator.eq(_assignment_lhs_stack_offset_8616(node), fact.offset)
            and id(node) in rendered_assignment_ids
            and _node_has_instruction_address_8616(node, project, fact.ins_addr)
        ):
            tagged_destination_ids.add(id(node))
        if not _is_same_stack_update_assignment_8616(
            node,
            cvar,
            fact.delta,
            source_expr,
            operation=fact.operation,
        ):
            continue
        if id(node) not in rendered_assignment_ids:
            continue
        matching_assignment_ids.add(id(node))
        if _node_has_instruction_address_8616(node, project, fact.ins_addr):
            tagged_match = True
    if tagged_match:
        return len(tagged_destination_ids) == 1
    return operator.eq(len(matching_assignment_ids), expected_semantic_count)


@dataclass
class _TaggedAssignmentReplacer8616:
    """Replace tagged fragments only when their execution scopes can agree."""

    root: StructuredAstValue
    project: AngrProjectValue
    ins_addr: cython.longlong
    replacement_factory: StructuredAstValue
    allow_tagged_iterator_expression: cython.bint
    replace_all_matches: cython.bint
    remove_duplicate_tagged_assignments: cython.bint
    already_materialized_predicate: StructuredAstValue
    already_materialized_attr: object
    candidate_position_predicate: Callable[[StructuredAstValue], bool] | None
    seen: object = field(default_factory=set)
    changed: cython.bint = False
    materialized: cython.bint = False

    def _already_materialized_8616(self, node: StructuredAstValue) -> cython.bint:
        """Record an already-materialized match without replacing it."""
        if callable(self.already_materialized_predicate) and self.already_materialized_predicate(node):
            if self.already_materialized_attr:
                setattr(self.root, self.already_materialized_attr, True)
            self.materialized = True
            return True
        return False

    def _replace_matching_8616(self, node: StructuredAstValue, tags: StructuredAstValue) -> StructuredAstValue:
        """Apply the factory to a matched tagged node."""
        if self.materialized and not self.replace_all_matches:
            return node
        replacement = self.replacement_factory(tags)
        if _is_same_stack_move_assignment_8616(
            node,
            getattr(replacement, "lhs", None),
            getattr(replacement, "rhs", None),
        ):
            self.root._inertia_stack_mov_assignment_already_present_8616 = True
            return node
        self.materialized = True
        self.changed = True
        return replacement

    def transform(self, node: StructuredAstValue) -> StructuredAstValue:
        """Replace a tagged CAssignment via the factory."""
        if isinstance(node, structured_c.CAssignment) and _node_has_instruction_address_8616(
            node, self.project, self.ins_addr
        ):
            if self.candidate_position_predicate is not None and not self.candidate_position_predicate(node):
                return node
            if self._already_materialized_8616(node):
                return node
            return self._replace_matching_8616(node, node.tags)
        return node

    def transform_iterator(self, node: object) -> StructuredAstValue:
        """Replace a tagged iterator expression when the pass allows it."""
        if not self.allow_tagged_iterator_expression:
            return node
        if isinstance(node, structured_c.CAssignment):
            return self.transform(node)
        if node is not None and _node_has_instruction_address_8616(node, self.project, self.ins_addr):
            if self._already_materialized_8616(node):
                return node
            return self._replace_matching_8616(node, getattr(node, "tags", None))
        return node

    def is_duplicate_tagged_assignment(self, node: StructuredAstValue) -> cython.bint:
        """Return whether the node is a later duplicate tagged assignment to drop."""
        return (
            self.remove_duplicate_tagged_assignments
            and self.materialized
            and not self.replace_all_matches
            and isinstance(node, structured_c.CAssignment)
            and _node_has_instruction_address_8616(node, self.project, self.ins_addr)
            and (self.candidate_position_predicate is None or self.candidate_position_predicate(node))
        )

    def replace_children(self, node: object) -> None:
        """Apply the transform to every child of a structured node."""
        if node is None or not type(node).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
            return
        node_id = id(node)
        if node_id in self.seen:
            return
        self.seen.add(node_id)
        self._replace_attr_children_8616(node)
        self._replace_case_children_8616(node)
        self._replace_pair_children_8616(node)

    def _replace_list_items_8616(self, value: object) -> None:
        """Transform list children, dropping duplicate tagged assignments."""
        item: object
        new_items = []
        list_changed = False
        for item in tuple(value):
            if self.is_duplicate_tagged_assignment(item):
                self.changed = True
                list_changed = True
                continue
            replacement = self.transform(item)
            if replacement is not item:
                list_changed = True
            self.replace_children(replacement)
            new_items.append(replacement)
        if list_changed:
            value[:] = new_items

    def _replace_attr_children_8616(self, node: StructuredAstValue) -> None:
        """Transform each child-bearing attribute in place."""
        value: object
        attr: object
        for attr in (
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
        ):
            if not hasattr(node, attr):
                continue
            with contextlib.suppress(Exception):
                value = getattr(node, attr)
                if isinstance(value, list):
                    self._replace_list_items_8616(value)
                elif value is not None:
                    replacement = self.transform_iterator(value) if attr in {"iteration", "iterator"} else self.transform(value)
                    if replacement is not value:
                        setattr(node, attr, replacement)
                        value = replacement
                    self.replace_children(value)

    def _replace_case_children_8616(self, node: StructuredAstValue) -> None:
        """Transform switch-case bodies in place."""
        cases: object
        item: object
        cases = getattr(node, "cases", None)
        if isinstance(cases, (list, tuple)):
            new_cases = []
            cases_changed = False
            for item in tuple(cases):
                if not isinstance(item, tuple) or len(item) != 2:
                    new_cases.append(item)
                    continue
                case_value, case_body = item
                replacement_body = self.transform(case_body)
                if replacement_body is not case_body:
                    cases_changed = True
                self.replace_children(replacement_body)
                new_cases.append((case_value, replacement_body))
            if cases_changed:
                node.cases = new_cases

    def _replace_pair_children_8616(self, node: StructuredAstValue) -> None:
        """Transform condition/body pair bodies in place."""
        condition_and_nodes: object
        body: object
        condition: object
        condition_and_nodes = getattr(node, "condition_and_nodes", None)
        if condition_and_nodes:
            new_pairs = []
            pair_changed = False
            for condition, body in tuple(condition_and_nodes):
                new_condition = condition
                new_body = self.transform(body)
                if new_body is not body:
                    pair_changed = True
                self.replace_children(new_body)
                new_pairs.append((new_condition, new_body))
            if pair_changed:
                with contextlib.suppress(Exception):
                    node.condition_and_nodes = new_pairs


def _replace_tagged_assignment_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    replacement_factory: StructuredAstValue,
    *,
    allow_tagged_iterator_expression: cython.bint = False,
    replace_all_matches: cython.bint = False,
    remove_duplicate_tagged_assignments: cython.bint = False,
    already_materialized_predicate: StructuredAstValue = None,
    already_materialized_attr: object = None,
    candidate_position_predicate: Callable[[StructuredAstValue], bool] | None = None,
) -> cython.bint:
    """Replace tagged fragments only when their execution scopes can agree."""
    from .stack_update_scope_guard import require_stack_update_scope_8616

    if allow_tagged_iterator_expression and remove_duplicate_tagged_assignments:
        require_stack_update_scope_8616(
            root, ins_addr,
            lambda node: _node_has_instruction_address_8616(node, project, ins_addr),
        )
    replacer = _TaggedAssignmentReplacer8616(
        root=root,
        project=project,
        ins_addr=ins_addr,
        replacement_factory=replacement_factory,
        allow_tagged_iterator_expression=allow_tagged_iterator_expression,
        replace_all_matches=replace_all_matches,
        remove_duplicate_tagged_assignments=remove_duplicate_tagged_assignments,
        already_materialized_predicate=already_materialized_predicate,
        already_materialized_attr=already_materialized_attr,
        candidate_position_predicate=candidate_position_predicate,
    )
    replacement_root = replacer.transform(root)
    if replacement_root is not root:
        return True
    replacer.replace_children(root)
    return replacer.changed


@cython.dataclasses.dataclass
class _TaggedStatementReplacer8616:
    """Replace a machine-tagged assignment in lists or control attributes."""

    project: StructuredAstValue
    ins_addr: cython.longlong
    replacement_factory: StructuredAstValue
    remove_duplicate_tagged_assignments: cython.bint = False
    changed: cython.bint = False
    materialized: cython.bint = False
    seen: object = field(default_factory=set)

    @cython.ccall
    def _visit_statement_list_8616(self, statements: object) -> None:
        """Replace or drop tagged assignments inside a statement list."""
        stmt: object
        new_statements = []
        list_changed = False
        for stmt in tuple(statements):
            if (
                self.materialized
                and self.remove_duplicate_tagged_assignments
                and isinstance(stmt, structured_c.CAssignment)
                and _node_has_instruction_address_8616(stmt, self.project, self.ins_addr)
            ):
                self.changed = True
                list_changed = True
                continue
            if (
                not self.materialized
                and isinstance(stmt, structured_c.CAssignment)
                and _node_has_instruction_address_8616(stmt, self.project, self.ins_addr)
            ):
                replacement = self.replacement_factory(stmt.tags)
                self.materialized = True
                if _is_same_stack_move_assignment_surface_8616(stmt, replacement):
                    new_statements.append(stmt)
                    self.visit(stmt)
                else:
                    self.changed = True
                    list_changed = True
                    new_statements.append(replacement)
                    self.visit(replacement)
                continue
            self.visit(stmt)
            new_statements.append(stmt)
        if list_changed:
            statements[:] = new_statements

    @cython.ccall
    def _visit_control_attr_8616(self, node: StructuredAstValue, attr: object) -> None:
        """Replace or drop a tagged assignment held in a control attribute."""
        child: object
        child = None
        with contextlib.suppress(Exception):
            child = getattr(node, attr, None)
        if child is None:
            return
        if (
            not self.materialized
            and isinstance(child, structured_c.CAssignment)
            and _node_has_instruction_address_8616(child, self.project, self.ins_addr)
        ):
            replacement = self.replacement_factory(child.tags)
            if _is_same_stack_move_assignment_surface_8616(child, replacement):
                self.materialized = True
                self.visit(child)
                return
            setattr(node, attr, replacement)
            child = replacement
            self.materialized = True
            self.changed = True
        elif (
            self.materialized
            and self.remove_duplicate_tagged_assignments
            and isinstance(child, structured_c.CAssignment)
            and _node_has_instruction_address_8616(child, self.project, self.ins_addr)
        ):
            setattr(node, attr, None)
            self.changed = True
            return
        self.visit(child)

    @cython.ccall
    def visit(self, node: object) -> None:
        """Replace the first assignment carrying the requested instruction tag."""
        pairs: object
        statements: object
        _condition: object
        attr: object
        body: object
        if node is None or id(node) in self.seen:
            return
        if not type(node).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
            return
        self.seen.add(id(node))

        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            self._visit_statement_list_8616(statements)

        for attr in ("body", "else_node", "initializer", "init", "iteration", "iterator"):
            self._visit_control_attr_8616(node, attr)

        pairs = None
        with contextlib.suppress(Exception):
            pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                self.visit(body)


@cython.ccall
def _replace_tagged_statement_assignment_8616(
    root: StructuredAstValue,
    project: StructuredAstValue,
    ins_addr: cython.longlong,
    replacement_factory: StructuredAstValue,
    *,
    remove_duplicate_tagged_assignments: cython.bint = False,
) -> cython.bint:
    """Replace a machine-tagged assignment in statement lists or structured control attributes."""
    replacer = _TaggedStatementReplacer8616(
        project,
        ins_addr,
        replacement_factory,
        remove_duplicate_tagged_assignments=remove_duplicate_tagged_assignments,
    )
    replacer.visit(root)
    return replacer.changed


@cython.ccall
def _dirty_stack_update_candidates_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackUpdateFact8616,
    cvar: StructuredAstValue,
    query_index: object,
) -> tuple[list[tuple[list[StructuredAstValue], cython.longlong, StructuredAstValue, StructuredAstValue]], list[tuple[object, object, object, object]]]:
    """Collect exact dirty-RHS stack-update candidates and observed diagnostics."""
    index: object
    owner: object
    statement: object
    if query_index is not None:
        query_index.require_root(root)
    candidates: list[
        tuple[list[StructuredAstValue], cython.longlong, structured_c.CAssignment, structured_c.CDirtyExpression]
    ] = []
    observed: list[tuple[object, object, object, object]] = []
    nodes = query_index.nodes if query_index is not None else _iter_structured_c_nodes_8616(root)
    for owner in nodes:
        if not isinstance(owner, structured_c.CStatements):
            continue
        for index, statement in enumerate(tuple(owner.statements or ())):
            if not isinstance(statement, structured_c.CAssignment):
                continue
            if not _same_stack_cvar_8616(statement.lhs, cvar):
                continue
            dirty_rhs = _strip_casts_8616(statement.rhs)
            if not isinstance(dirty_rhs, structured_c.CDirtyExpression):
                continue
            # Diagnostic fields belong to angr's dynamic dirty-expression boundary.
            dirty = dirty_rhs.dirty
            observed.append(
                (
                    statement.tags,
                    dirty_rhs.tags,
                    getattr(dirty, "varid", None),
                    getattr(dirty, "name", None),
                )
            )
            if not (
                _node_has_instruction_address_8616(statement, project, fact.ins_addr)
                or _node_has_instruction_address_8616(dirty_rhs, project, fact.ins_addr)
            ):
                continue
            candidates.append((owner.statements, index, statement, dirty_rhs))
    return candidates, observed


@cython.ccall
def _replace_unique_tagged_dirty_stack_update_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackUpdateFact8616,
    cvar: StructuredAstValue,
    replacement_factory: Callable[[StructuredAstValue], StructuredAstValue],
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> cython.bint:
    """Replace one rendered dirty RHS carrying an exact stack-update tag.

    angr may preserve a direct BP-relative update as ``stack_slot = dirty``
    while attaching the machine instruction address only to the dirty RHS.
    The ordinary tagged-assignment path cannot see that nested tag.  Consume
    it only when one rendered assignment has both the proven stack identity
    and the exact instruction tag; duplicate candidates remain untouched.
    """
    candidates, observed = _dirty_stack_update_candidates_8616(root, project, fact, cvar, query_index)
    if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
        log.warning(
            "[direct-stack-update-dirty] ins=%#x offset=%d observed=%r exact_candidates=%d",
            fact.ins_addr,
            fact.offset,
            tuple(observed),
            len(candidates),
        )
    if len(candidates) != 1:
        return False
    statements, index, statement, dirty_rhs = candidates[0]
    tags = (
        statement.tags
        if _node_has_instruction_address_8616(statement, project, fact.ins_addr)
        else dirty_rhs.tags
    )
    statements[index] = replacement_factory(tags)
    return True


@cython.dataclasses.dataclass
class _TaggedCallReplacer8616:
    """Project an owned call result to stack storage while retaining word carriers."""

    root: StructuredAstValue
    project: StructuredAstValue
    call_ins_addr: StructuredAstValue
    call_target: StructuredAstValue
    accepted_call_names: StructuredAstValue
    replacement_factory: StructuredAstValue
    seen: object = field(default_factory=set)
    materialized_assignment: StructuredAstValue = None
    untagged_candidates: object = field(default_factory=list)
    call_stmt_summaries: object = field(default_factory=list)

    @cython.ccall
    def call_statement_identity_8616(
        self,
        stmt: StructuredAstValue,
    ) -> tuple[str | None, cython.bint, cython.bint, cython.bint]:
        """Return name, target match, tag state, and direct-call shape."""
        call_expr: object
        observed_name: object
        tagged = _node_has_instruction_address_8616(stmt, self.project, self.call_ins_addr)
        observed_name = _function_call_name_8616(stmt)
        call_expr = None
        if isinstance(stmt, structured_c.CAssignment):
            rhs = stmt.rhs
            if (
                _function_call_name_8616(rhs) is not None
                or _function_call_target_addr_8616(rhs) is not None
            ):
                call_expr = rhs
        elif isinstance(stmt, structured_c.CExpressionStatement):
            call_expr = stmt.expr
        elif isinstance(stmt, structured_c.CReturn):
            call_expr = stmt.retval
        elif isinstance(stmt, structured_c.CFunctionCall):
            call_expr = stmt
        if call_expr is not None:
            tagged = tagged or _node_has_instruction_address_8616(
                call_expr, self.project, self.call_ins_addr
            )
        if observed_name is None and call_expr is not None:
            observed_name = _function_call_name_8616(call_expr)
        target_matches = _function_call_target_matches_8616(
            call_expr,
            self.project,
            self.call_target,
        )
        return observed_name, target_matches, tagged, call_expr is not None

    @cython.ccall
    def is_target_call_statement(self, stmt: StructuredAstValue) -> cython.bint:
        """Check whether a tagged statement is the call being materialized."""
        observed_name: object
        if (
            isinstance(stmt, structured_c.CAssignment)
            and isinstance(_c_expr_stack_offset_8616(stmt.lhs), int)
        ):
            # A stack-local low-half assignment is a carrier, not the
            # full-width destination. Materialize the wide assignment first,
            # then consume the exact carrier below. Word SSA/register carriers
            # retain their definitions through the call-result bridge below.
            return False
        observed_name, target_matches, tagged, has_direct_call = (
            self.call_statement_identity_8616(stmt)
        )
        if not tagged or not has_direct_call:
            return False
        name_matches = observed_name is not None and (
            not self.accepted_call_names or observed_name in self.accepted_call_names
        )
        return target_matches or name_matches or isinstance(self.call_target, int)

    @cython.ccall
    def is_unique_untagged_target_call_statement(self, stmt: StructuredAstValue) -> cython.bint:
        """Check whether an untagged call statement uniquely matches the requested call."""
        observed_name: object
        if (
            isinstance(stmt, structured_c.CAssignment)
            and _cvar_register_name_8616(_strip_casts_8616(stmt.lhs)) != "ax"
        ):
            return False
        observed_name, target_matches, tagged, has_direct_call = (
            self.call_statement_identity_8616(stmt)
        )
        if tagged or not has_direct_call:
            return False
        name_matches = observed_name is not None and (
            not self.accepted_call_names or observed_name in self.accepted_call_names
        )
        return target_matches or name_matches

    @cython.ccall
    def visit(self, node: object) -> None:
        """Replace the tagged call statement with the stack assignment."""
        statements: object
        if node is None or id(node) in self.seen:
            return
        if not type(node).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
            return
        self.seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            self._visit_statements_8616(statements)
        self._visit_child_links_8616(node)

    def _visit_statements_8616(self, statements: object) -> None:
        """Replace the matching tagged call in one statement list."""
        index: object
        stmt: object
        for index, stmt in enumerate(tuple(statements)):
            prefer_later_non_assignment = isinstance(stmt, structured_c.CAssignment) and any(
                not isinstance(candidate_stmt, structured_c.CAssignment)
                and self.is_target_call_statement(candidate_stmt)
                for candidate_stmt in iter(tuple(statements)[index + 1 :])
            )
            if (
                self.materialized_assignment is None
                and not prefer_later_non_assignment
                and self.is_target_call_statement(stmt)
            ):
                replacement = self.replacement_factory({"ins_addr": self.call_ins_addr})
                if not isinstance(replacement, structured_c.CAssignment):
                    continue
                statements[index] = preserve_word_call_carrier_8616(stmt, replacement)
                self.materialized_assignment = replacement
                self.visit(replacement)
                continue
            self.visit(stmt)

    @cython.ccall
    def _visit_child_links_8616(self, node: StructuredAstValue) -> None:
        """Recurse into loop fields and condition/body pairs."""
        child: object
        pairs: object
        _condition: object
        attr: object
        body: object
        for attr in ("body", "else_node", "initializer", "init", "iteration", "iterator"):
            child = None
            with contextlib.suppress(Exception):
                child = getattr(node, attr, None)
            if child is not None:
                self.visit(child)
        pairs = None
        with contextlib.suppress(Exception):
            pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                self.visit(body)

    @cython.ccall
    def collect_untagged(self, node: object) -> None:
        """Collect fallback untagged call statements matching the same call name."""
        statements: object
        index: object
        stmt: object
        if node is None or id(node) in self.seen:
            return
        if not type(node).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
            return
        self.seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            for index, stmt in enumerate(tuple(statements)):
                if self.is_unique_untagged_target_call_statement(stmt):
                    self.untagged_candidates.append((statements, index))
                self.collect_untagged(stmt)
        self._collect_untagged_children_8616(node)

    @cython.ccall
    def _collect_untagged_children_8616(self, node: StructuredAstValue) -> None:
        """Recurse the untagged collector into child links and pairs."""
        child: object
        pairs: object
        _condition: object
        attr: object
        body: object
        for attr in ("body", "else_node", "initializer", "init", "iteration", "iterator"):
            child = None
            with contextlib.suppress(Exception):
                child = getattr(node, attr, None)
            if child is not None:
                self.collect_untagged(child)
        pairs = None
        with contextlib.suppress(Exception):
            pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                self.collect_untagged(body)

    @cython.ccall
    def collect_call_stmt_summaries(self, node: object) -> None:
        """Collect debug summaries for call statements when no fallback matched."""
        statements: object
        stmt: object
        if node is None or id(node) in self.seen:
            return
        if not type(node).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
            return
        self.seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            for stmt in tuple(statements):
                self._collect_stmt_summary_8616(stmt)
        self._collect_summary_children_8616(node)

    def _collect_stmt_summary_8616(self, stmt: StructuredAstValue) -> None:
        """Record one statement's call names and shape for the debug dump."""
        call_names = tuple(
            name
            for name in iter(
                _function_call_name_8616(call_node)
                for call_node in builtins.iter(_iter_structured_c_nodes_8616(stmt))
                if isinstance(call_node, structured_c.CFunctionCall)
            )
            if isinstance(name, str)
        )
        if call_names:
            self.call_stmt_summaries.append(
                (
                    type(stmt).__name__,
                    call_names,
                    getattr(stmt, "tags", None),
                    tuple(
                        attr
                        for attr in iter(("expr", "retval", "body", "statements", "stmts", "condition"))
                        if hasattr(stmt, attr)
                    ),
                )
            )
        self.collect_call_stmt_summaries(stmt)

    @cython.ccall
    def _collect_summary_children_8616(self, node: StructuredAstValue) -> None:
        """Recurse the summary collector into child links and pairs."""
        child: object
        pairs: object
        _condition: object
        attr: object
        body: object
        for attr in ("body", "else_node", "initializer", "init", "iteration", "iterator", "stmts"):
            with contextlib.suppress(Exception):
                child = getattr(node, attr, None)
            if child is not None:
                self.collect_call_stmt_summaries(child)
        pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                self.collect_call_stmt_summaries(body)

    @cython.ccall
    def _debug_untagged_mismatch_8616(self) -> None:
        """Emit call-statement summaries when the untagged fallback is ambiguous."""
        if not (
            os.environ.get("INERTIA_DEBUG_STACK_NOISE") and len(self.untagged_candidates) != 1
        ):
            return
        self.seen.clear()
        self.collect_call_stmt_summaries(self.root)
        log.warning(
            "[direct-stack-mov-idiv-call] candidate-count=%d ins=%s target=%s accepted=%r summaries=%r",
            len(self.untagged_candidates),
            self.call_ins_addr,
            self.call_target,
            tuple(sorted(self.accepted_call_names)),
            tuple(self.call_stmt_summaries[:16]),
        )

    @cython.ccall
    def _untagged_fallback_8616(self, exact_callsite_present: cython.bint) -> None:
        """Replace the unique untagged matching call statement if present."""
        if self.materialized_assignment is not None or exact_callsite_present:
            return
        self.seen.clear()
        self.collect_untagged(self.root)
        self._debug_untagged_mismatch_8616()
        if len(self.untagged_candidates) == 1:
            statements, index = self.untagged_candidates[0]
            replacement = self.replacement_factory({"ins_addr": self.call_ins_addr})
            if isinstance(replacement, structured_c.CAssignment):
                statements[index] = replacement
                self.materialized_assignment = replacement


def _replace_tagged_call_statement_with_stack_assignment_8616(
    root: StructuredAstValue,
    project: object,
    call_ins_addr: int | None,
    call_name: object,
    replacement_factory: Callable[[StructuredAstValue], StructuredAstValue],
    *,
    call_target: int | None = None,
) -> structured_c.CAssignment | None:
    """Project an owned call result to stack storage while retaining word carriers."""
    if not isinstance(call_ins_addr, int):
        return None
    accepted_call_names: set[str] = set()
    if isinstance(call_name, str) and call_name:
        accepted_call_names.add(call_name.lstrip("_"))
    if isinstance(call_target, int) and project is not None:
        with contextlib.suppress(Exception):
            resolved_name, _callee, _resolved_target = _callee_name_for_direct_stack_move_8616(project, call_target)
            if isinstance(resolved_name, str) and resolved_name:
                accepted_call_names.add(resolved_name.lstrip("_"))
    replacer = _TaggedCallReplacer8616(
        root=root,
        project=project,
        call_ins_addr=call_ins_addr,
        call_target=call_target,
        accepted_call_names=accepted_call_names,
        replacement_factory=replacement_factory,
    )
    replacer.visit(root)
    exact_callsite_present = any(
        isinstance(node, structured_c.CFunctionCall)
        and _node_has_instruction_address_8616(node, project, call_ins_addr)
        for node in builtins.iter(_iter_structured_c_nodes_8616(root))
    )
    replacer._untagged_fallback_8616(exact_callsite_present)
    return replacer.materialized_assignment


@cython.dataclasses.dataclass
class _TaggedReloadReplacer8616:
    """Replace one tagged reload, distinguishing an idempotent existing value."""

    project: StructuredAstValue
    ins_addr: StructuredAstValue
    dst_reg_name: StructuredAstValue
    source_cvar: StructuredAstValue
    seen: object
    placement: StructuredAstValue = _DirectStackReloadPlacement8616.NO_MATCH

    @cython.ccall
    def transform(self, node: StructuredAstValue) -> StructuredAstValue:
        """Replace the matching tagged reload's RHS with the stack source."""
        if not isinstance(node, structured_c.CAssignment):
            return node
        if not _node_has_instruction_address_8616(node, self.project, self.ins_addr):
            return node
        lhs = _strip_casts_8616(node.lhs)
        if operator.ne(_cvar_register_name_8616(lhs), self.dst_reg_name):
            return node
        if self.placement.present:
            return node
        if _same_stack_cvar_8616(node.rhs, self.source_cvar):
            self.placement = _DirectStackReloadPlacement8616.ALREADY_PRESENT
            return node
        self.placement = _DirectStackReloadPlacement8616.MATERIALIZED
        return structured_c.CAssignment(
            node.lhs,
            self.source_cvar,
            codegen=getattr(self.source_cvar, "codegen", None),
            tags=node.tags,
        )

    @cython.ccall
    def replace_children(self, node: object) -> None:
        """Apply the transform to every child, stopping once placed."""
        if self.placement.present or node is None or not type(node).__module__.startswith(
            "angr.analyses.decompiler.structured_codegen"
        ):
            return
        node_id = id(node)
        if node_id in self.seen:
            return
        self.seen.add(node_id)
        self._replace_attr_children_8616(node)
        self._replace_pair_children_8616(node)

    @cython.ccall
    def _replace_attr_children_8616(self, node: StructuredAstValue) -> None:
        """Transform each child-bearing attribute in place."""
        value: object
        attr: object
        index: object
        item: object
        for attr in (
            "statements",
            "lhs",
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
                        if self.placement.present:
                            return
                        replacement = self.transform(item)
                        if replacement is not item:
                            value[index] = replacement
                        self.replace_children(value[index])
                elif value is not None:
                    replacement = self.transform(value)
                    if replacement is not value:
                        setattr(node, attr, replacement)
                        value = replacement
                    self.replace_children(value)

    @cython.ccall
    def _replace_pair_children_8616(self, node: StructuredAstValue) -> None:
        """Transform condition/body pairs in place."""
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
                self.replace_children(new_condition)
                self.replace_children(new_body)
                new_pairs.append((new_condition, new_body))
            if pair_changed:
                with contextlib.suppress(Exception):
                    node.condition_and_nodes = new_pairs


@cython.ccall
def _indexed_reload_candidate_8616(
    indexed_candidates: StructuredAstValue,
    project: StructuredAstValue,
    fact: DirectStackReloadFact8616,
    source_cvar: StructuredAstValue,
) -> _DirectStackReloadPlacement8616:
    """Match or replace a reload through the tagged-assignment index."""
    candidate: object
    for candidate in indexed_candidates:
        if not _node_has_instruction_address_8616(
            candidate,
            project,
            fact.ins_addr,
        ):
            continue
        lhs = _strip_casts_8616(candidate.lhs)
        if operator.ne(_cvar_register_name_8616(lhs), fact.dst_reg_name):
            continue
        if _same_stack_cvar_8616(candidate.rhs, source_cvar):
            return _DirectStackReloadPlacement8616.ALREADY_PRESENT
        candidate.rhs = source_cvar
        return _DirectStackReloadPlacement8616.MATERIALIZED
    return _DirectStackReloadPlacement8616.NO_MATCH


@cython.ccall
def _replace_tagged_register_reload_assignment_8616(
    root: StructuredAstValue,
    project: StructuredAstValue,
    fact: DirectStackReloadFact8616,
    source_cvar: StructuredAstValue,
    *,
    candidate_index: TaggedAssignmentAddressIndex8616 | None = None,
) -> _DirectStackReloadPlacement8616:
    """Replace one tagged reload, distinguishing an idempotent existing value."""
    indexed_candidates: object
    candidate_addresses = _candidate_ins_addrs_8616(project, fact.ins_addr)
    if candidate_index is not None:
        indexed_candidates = candidate_index.candidate_assignments(candidate_addresses)
        if indexed_candidates is not None:
            return _indexed_reload_candidate_8616(
                indexed_candidates, project, fact, source_cvar
            )
    replacer = _TaggedReloadReplacer8616(
        project=project,
        ins_addr=fact.ins_addr,
        dst_reg_name=fact.dst_reg_name,
        source_cvar=source_cvar,
        seen=set(),
    )
    replacement_root = replacer.transform(root)
    if replacement_root is not root:
        return cast("_DirectStackReloadPlacement8616", replacer.placement)
    replacer.replace_children(root)
    return cast("_DirectStackReloadPlacement8616", replacer.placement)


@cython.ccall
def _c_expr_stack_offset_8616(node: StructuredAstValue) -> int | None:
    if isinstance(node, structured_c.CVariable):
        variable = node.variable
        if isinstance(variable, SimStackVariable) and getattr(variable, "base", None) == "bp":
            offset = _canonical_stack_offset_8616(variable.offset)
            return offset if isinstance(offset, int) else None
    return None


def _expr_reads_stack_offset_8616(node: StructuredAstValue, offset: cython.longlong) -> cython.bint:
    seen: set[cython.longlong] = set()

    def walk(current: object) -> cython.bint:
        attr: object
        if current is None:
            return False
        if isinstance(current, (list, tuple)):
            return any(walk(item) for item in iter(current))
        marker = id(current)
        if marker in seen:
            return False
        seen.add(marker)
        if operator.eq(_c_expr_stack_offset_8616(current), offset):
            return True
        if not type(current).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
            return False
        for attr in (
            "lhs",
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
            "condition_and_nodes",
        ):
            if hasattr(current, attr):
                with contextlib.suppress(Exception):
                    if walk(getattr(current, attr)):
                        return True
        return False

    return walk(node)


@cython.ccall
def _assignment_lhs_stack_offset_8616(node: StructuredAstValue) -> int | None:
    if not isinstance(node, structured_c.CAssignment):
        return None
    return _c_expr_stack_offset_8616(node.lhs)


def _node_contains_instruction_address_8616(
    node: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
) -> cython.bint:
    """Return whether an exact instruction tag occurs within one C subtree."""
    return any(
        _node_has_instruction_address_8616(candidate, project, ins_addr)
        for candidate in builtins.iter(_iter_structured_c_nodes_8616(node))
    )


@cython.ccall
def _transparent_statement_slots_8616(
    body: StructuredAstValue,
) -> tuple[tuple[list[StructuredAstValue], cython.longlong, StructuredAstValue], ...]:
    """Flatten only sequencing containers while retaining replacement slots."""
    index: object
    statement: object
    if not isinstance(body, structured_c.CStatements):
        return ()
    slots: list[tuple[list[StructuredAstValue], cython.longlong, StructuredAstValue]] = []
    for index, statement in enumerate(tuple(body.statements or ())):
        if isinstance(statement, structured_c.CStatements):
            slots.extend(_transparent_statement_slots_8616(statement))
        else:
            slots.append((body.statements, index, statement))
    return tuple(slots)


def _while_loop_update_candidates_8616(
    loop: StructuredAstValue,
    project: AngrProjectValue,
    guard_addr: cython.longlong,
    cvar: StructuredAstValue,
) -> object:
    """Return the unique post-guard dirty update inside one while loop."""
    index: object
    owner: object
    slot: object
    statement: object
    slots = _transparent_statement_slots_8616(loop.body)
    guard_indexes = tuple(
        index
        for index, (_owner, _slot, statement) in builtins.iter(enumerate(slots))
        if _node_contains_instruction_address_8616(
            statement,
            project,
            guard_addr,
        )
    )
    if len(guard_indexes) != 1:
        return []
    guard_index = guard_indexes[0]
    loop_candidates: list[
        tuple[list[StructuredAstValue], cython.longlong, structured_c.CAssignment]
    ] = []
    for index, (owner, slot, statement) in enumerate(slots):
        if index <= guard_index or not isinstance(
            statement,
            structured_c.CAssignment,
        ):
            continue
        if not _same_stack_cvar_8616(statement.lhs, cvar):
            continue
        if not isinstance(
            _strip_casts_8616(statement.rhs),
            structured_c.CDirtyExpression,
        ):
            continue
        loop_candidates.append((owner, slot, statement))
    if len(loop_candidates) == 1:
        return loop_candidates
    return []


@cython.ccall
def _remove_conflicting_tagged_stack_update_assignments_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackUpdateFact8616,
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> cython.longlong:
    """Remove statement-list stack aliases disproven by a preserved loop update."""
    statements: object
    node: object
    statement: object
    if query_index is not None:
        query_index.require_root(root)
    removed_count = 0
    nodes = query_index.nodes if query_index is not None else tuple(_iter_structured_c_nodes_8616(root))
    for node in nodes:
        # Structured-codegen nodes are a third-party dynamic boundary.
        statements = getattr(node, "statements", None)
        if not isinstance(statements, list):
            continue
        kept_statements: list[StructuredAstValue] = []
        for statement in statements:
            lhs_offset = _assignment_lhs_stack_offset_8616(statement)
            conflicts_with_fact = (
                isinstance(lhs_offset, int)
                and operator.ne(lhs_offset, fact.offset)
                and _node_has_instruction_address_8616(
                    statement,
                    project,
                    fact.ins_addr,
                )
            )
            if conflicts_with_fact:
                removed_count += 1
                continue
            kept_statements.append(statement)
        if operator.ne(len(kept_statements), len(statements)):
            statements[:] = kept_statements
    return removed_count


@cython.ccall
def _loop_initializer_8616(loop: StructuredAstValue) -> StructuredAstValue:
    """Return the first present loop initializer field."""
    value: object
    attr: object
    for attr in ("initializer", "init"):
        if hasattr(loop, attr):
            with contextlib.suppress(Exception):
                value = getattr(loop, attr)
                if value is not None:
                    return value
    return None


@cython.ccall
def _loop_iterator_8616(
    loop: StructuredAstValue,
) -> tuple[str | None, StructuredAstValue]:
    """Return the first present loop iterator field and its attribute name."""
    value: object
    attr: object
    for attr in ("iterator", "iteration"):
        if hasattr(loop, attr):
            with contextlib.suppress(Exception):
                value = getattr(loop, attr)
                if value is not None:
                    return attr, value
    return None, None


@cython.dataclasses.dataclass
class _LoopIteratorRewriter8616:
    """Rewrite placeholder loop iterators for a proven stack update."""

    root: StructuredAstValue
    cvar: StructuredAstValue
    target_offset: StructuredAstValue
    delta: StructuredAstValue
    replacement_factory: StructuredAstValue
    source_expr: StructuredAstValue
    seen: object
    changed: cython.bint = False

    @cython.ccall
    def _is_placeholder_iterator_8616(self, iterator: object) -> cython.bint:
        """Return whether the iterator does not own the target stack offset."""
        if iterator is None:
            return False
        if isinstance(iterator, structured_c.CAssignment):
            return bool(operator.ne(_assignment_lhs_stack_offset_8616(iterator), self.target_offset))
        return True

    @cython.ccall
    def maybe_rewrite_loop(self, loop: StructuredAstValue) -> None:
        """Rewrite the loop iterator when it is a placeholder for this update."""
        condition: object
        iterator_attr: object
        initializer = _loop_initializer_8616(loop)
        if operator.ne(_assignment_lhs_stack_offset_8616(initializer), self.target_offset):
            return
        condition = getattr(loop, "condition", None) or getattr(loop, "cond", None)
        if condition is not None and not _expr_reads_stack_offset_8616(
            condition, self.target_offset
        ):
            return
        iterator_attr, iterator = _loop_iterator_8616(loop)
        if iterator_attr is None:
            return
        if self.source_expr is not None and _is_same_stack_update_assignment_8616(
            iterator, self.cvar, self.delta, self.source_expr
        ):
            self.root._inertia_stack_update_assignment_already_present_8616 = True
            return
        if not self._is_placeholder_iterator_8616(iterator):
            return
        replacement = self.replacement_factory(getattr(iterator, "tags", None))
        setattr(loop, iterator_attr, replacement)
        self.changed = True

    @cython.ccall
    def walk(self, node: object) -> None:
        """Walk the structured-C tree and rewrite matching loop iterators."""
        item: object
        if node is None:
            return
        if isinstance(node, (list, tuple)):
            for item in tuple(node):
                self.walk(item)
            return
        marker = id(node)
        if marker in self.seen:
            return
        self.seen.add(marker)
        if isinstance(node, structured_c.CForLoop):
            self.maybe_rewrite_loop(node)
        if not type(node).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
            return
        self._walk_children_8616(node)

    @cython.ccall
    def _walk_children_8616(self, node: StructuredAstValue) -> None:
        """Recurse into loop-bearing attributes and condition/body pairs."""
        condition_and_nodes: object
        attr: object
        body: object
        condition: object
        for attr in (
            "statements",
            "body",
            "else_node",
            "iftrue",
            "iffalse",
            "initializer",
            "init",
        ):
            if hasattr(node, attr):
                with contextlib.suppress(Exception):
                    self.walk(getattr(node, attr))
        condition_and_nodes = getattr(node, "condition_and_nodes", None)
        if condition_and_nodes:
            for condition, body in tuple(condition_and_nodes):
                self.walk(condition)
                self.walk(body)


@cython.ccall
def _replace_stack_update_loop_iterator_8616(
    root: StructuredAstValue,
    cvar: StructuredAstValue,
    width: cython.longlong,
    delta: cython.longlong,
    replacement_factory: StructuredAstValue,
    source_expr: StructuredAstValue = None,
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> cython.bint:
    node: object
    target_offset = _c_expr_stack_offset_8616(cvar)
    if not isinstance(target_offset, int):
        return False
    rewriter = _LoopIteratorRewriter8616(
        root=root,
        cvar=cvar,
        target_offset=target_offset,
        delta=delta,
        replacement_factory=replacement_factory,
        source_expr=source_expr,
        seen=set(),
    )
    if query_index is None:
        rewriter.walk(root)
    else:
        query_index.require_root(root)
        for node in query_index.nodes:
            if isinstance(node, structured_c.CForLoop):
                rewriter.maybe_rewrite_loop(node)
    return rewriter.changed


@cython.dataclasses.dataclass
class _PrecontrolReplacer8616:
    """Replace the first proven pre-control assignment to one stack object."""

    root: StructuredAstValue
    dst_cvar: StructuredAstValue
    replacement: StructuredAstValue
    allow_low_half_lhs: StructuredAstValue
    insert_before_control_when_no_match: StructuredAstValue
    refused: object = field(default_factory=list)

    @cython.ccall
    def scan_container(self, container: StructuredAstValue, path: object) -> cython.bint:
        """Scan one statement container for the replaceable pre-control store."""
        result: object
        statements: object
        index: object
        stmt: object
        statements = getattr(container, "statements", None)
        if not isinstance(statements, list):
            self.refused.append(f"no-statements:path={path}:type={type(container).__name__}")
            return False
        for index, stmt in enumerate(tuple(statements)):
            result = self._process_statement_8616(statements, index, stmt, f"{path}.{index}")
            if result is not None:
                return result
        return False

    @cython.ccall
    def _process_statement_8616(
        self,
        statements: object,
        index: cython.longlong,
        stmt: StructuredAstValue,
        item_path: object,
    ) -> bool | None:
        """Dispatch one statement; None means keep scanning this container."""
        nested: object
        if _is_control_statement_8616(stmt):
            return self._control_gate_8616(statements, index, stmt, item_path)
        nested = getattr(stmt, "statements", None)
        if isinstance(nested, list):
            return True if self.scan_container(stmt, item_path) else None
        if not isinstance(stmt, structured_c.CAssignment):
            self.refused.append(
                f"not-assignment:path={item_path}:type={type(stmt).__name__}"
            )
            return None
        lhs = stmt.lhs
        if not _same_stack_cvar_8616(lhs, self.dst_cvar) and not (
            self.allow_low_half_lhs and _same_stack_low_half_cvar_8616(lhs, self.dst_cvar)
        ):
            self.refused.append(
                "lhs-mismatch:"
                f"path={item_path}:lhs={_stack_cvar_identity_8616(stmt.lhs)}:"
                f"dst={_stack_cvar_identity_8616(self.dst_cvar)}"
            )
            return None
        dst_offset = _c_expr_stack_offset_8616(self.dst_cvar)
        if isinstance(dst_offset, int) and _expr_reads_stack_offset_8616(stmt.rhs, dst_offset):
            self.refused.append(
                f"rhs-reads-destination:path={item_path}:dst={_stack_cvar_identity_8616(self.dst_cvar)}"
            )
            return None
        if _is_same_stack_move_assignment_8616(stmt, self.dst_cvar, self.replacement.rhs):
            self.root._inertia_stack_mov_assignment_already_present_8616 = True
            return False
        statements[index] = self.replacement
        return True

    @cython.ccall
    def _control_gate_8616(
        self,
        statements: object,
        index: cython.longlong,
        stmt: StructuredAstValue,
        item_path: object,
    ) -> cython.bint:
        """Stop at control flow, optionally inserting just before it."""
        self.refused.append(
            f"control-before-match:path={item_path}:type={type(stmt).__name__}"
        )
        self.root._inertia_stack_mov_refused_reasons_8616 = tuple(self.refused)
        if (
            self.insert_before_control_when_no_match
            and not _insertion_point_has_stack_move_assignment_8616(
                statements,
                index,
                self.dst_cvar,
                self.replacement.rhs,
            )
        ):
            statements.insert(index, self.replacement)
            return True
        return False


@cython.ccall
def _replace_precontrol_stack_assignment_8616(
    root: StructuredAstValue,
    dst_cvar: StructuredAstValue,
    replacement: StructuredAstValue,
    *,
    allow_low_half_lhs: cython.bint = False,
    insert_before_control_when_no_match: cython.bint = False,
) -> cython.bint:
    """Replace the first proven pre-control assignment to one stack object."""
    replacer = _PrecontrolReplacer8616(
        root=root,
        dst_cvar=dst_cvar,
        replacement=replacement,
        allow_low_half_lhs=allow_low_half_lhs,
        insert_before_control_when_no_match=insert_before_control_when_no_match,
    )
    if replacer.scan_container(root, "root"):
        return True
    root._inertia_stack_mov_refused_reasons_8616 = tuple(replacer.refused)
    return False


def _reconcile_materialized_signed_idiv_call_order_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    codegen: StructuredCodegenValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue,
) -> tuple[cython.bint, cython.longlong]:
    """Move a replayed remainder assignment back to its exact call carrier."""
    assignment: object
    call_source_expr: object
    if fact.source_kind is not DirectStackMoveSourceKind8616.SIGNED_IDIV_REMAINDER:
        return False, 0
    call_source_expr = _direct_stack_move_source_expr_8616(
        codegen,
        fact,
        dst_cvar,
        reuse_call_result=False,
    )
    if call_source_expr is None or not _expr_contains_function_call_8616(
        call_source_expr,
    ):
        return False, 0

    def replacement_factory(
        tags: StructuredAstValue,
        *,
        _dst_cvar: StructuredAstValue = dst_cvar,
        _source_expr: StructuredAstValue = call_source_expr,
    ) -> StructuredAstValue:
        """Build the exact remainder assignment at the binary call position."""
        return _direct_stack_move_assignment_8616(
            codegen,
            _dst_cvar,
            _source_expr,
            tags=tags,
        )

    assignment = _replace_tagged_call_statement_with_stack_assignment_8616(
        root,
        project,
        fact.source_call_ins_addr,
        fact.source_call_name,
        replacement_factory,
        call_target=fact.source_call_target,
    )
    if assignment is None:
        return False, 0
    duplicate_count = _remove_duplicate_stack_move_assignments_8616(
        root,
        project,
        fact.ins_addr,
        dst_cvar,
        call_source_expr,
        assignment,
    )
    if isinstance(fact.source_call_ins_addr, int):
        duplicate_count += _remove_duplicate_stack_move_assignments_8616(
            root,
            project,
            fact.source_call_ins_addr,
            dst_cvar,
            call_source_expr,
            assignment,
        )
    return True, duplicate_count


def _prune_inverse_stack_move_artifacts_8616(
    root: StructuredAstValue,
    facts: object,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue,
    source_expr: StructuredAstValue,
) -> cython.longlong:
    """Remove stack-copy assignments contradicted by a binary-proven MOV direction."""
    source_offset: object
    if fact.source_kind is not DirectStackMoveSourceKind8616.STACK_SLOT:
        return 0
    dst_offset = _c_expr_stack_offset_8616(dst_cvar)
    source_offset = _c_expr_stack_offset_8616(source_expr)
    if source_offset is None and isinstance(fact.source_offset, int):
        source_offset = _canonical_stack_offset_8616(fact.source_offset)
    if not isinstance(dst_offset, int) or not isinstance(source_offset, int) or operator.eq(dst_offset, source_offset):
        return 0
    has_inverse_fact = any(
        candidate.source_kind is DirectStackMoveSourceKind8616.STACK_SLOT
        and operator.eq(_canonical_stack_offset_8616(candidate.dst_offset), source_offset)
        and operator.eq(_canonical_stack_offset_8616(candidate.source_offset), dst_offset)
        for candidate in iter(facts)
    )
    if has_inverse_fact:
        return 0

    def is_inverse_assignment(node: StructuredAstValue) -> cython.bint:
        """Return whether a node is an exact inverse stack-copy assignment."""
        lhs: object
        rhs: object
        lhs = getattr(node, "lhs", None)
        rhs = getattr(node, "rhs", None)
        lhs_offset = _c_expr_stack_offset_8616(_strip_casts_8616(lhs))
        rhs_offset = _c_expr_stack_offset_8616(_strip_casts_8616(rhs))
        return (
            isinstance(node, structured_c.CAssignment)
            and (lhs_offset == source_offset or _same_stack_cvar_8616(lhs, source_expr))
            and (rhs_offset == dst_offset or _same_stack_move_rhs_8616(rhs, dst_cvar))
        )

    def statement_is_inverse_assignment(node: StructuredAstValue) -> cython.bint:
        """Return whether a statement or its expr is an inverse assignment."""
        expr: object
        if is_inverse_assignment(node):
            return True
        expr = getattr(node, "expr", None)
        return is_inverse_assignment(expr)

    pruner = _StatementListPruner8616(
        drop=statement_is_inverse_assignment,
        seen=set(),
        child_attrs=("body", "else_node", "initializer", "init", "iteration", "iterator"),
    )
    pruner.visit(root)
    return pruner.removed
