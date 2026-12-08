# cython: language_level=3, infer_types=True
"""Inserters of materialized stack moves at loop boundaries and first uses.

Layer: Types/Lowering.
Responsibility: insert materialized moves at loop body start, do-while body start, before the first
stack, offset or register use and before the nearest following tagged statement.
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

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from capstone.x86_const import X86_OP_IMM

from inertia.lowering.structured_tags import copy_structured_tags_8616

from .real_mode_linear_call_frame_prunes import (
    _comparable_instruction_addr_8616,
    _direct_stack_move_first_machine_control_addr_8616,
    _instruction_addr_range_in_node_8616,
    _statement_instruction_addr_8616,
)
from .real_mode_linear_contracts import (
    AngrProjectValue,
    DirectGlobalLoopInsertionStatus8616,
    StructuredAstValue,
    _boundary_tuple_8616,
    log,
)
from .real_mode_linear_expressions import _iter_structured_c_nodes_8616
from .real_mode_linear_low_half import (
    _generated_stack_cvar_names_8616,
    _is_control_statement_8616,
    _same_stack_cvar_8616,
    _same_stack_move_rhs_8616,
    _stack_cvar_identity_8616,
    _structured_cvar_names_8616,
)
from .real_mode_linear_stack_cvars import (
    _candidate_ins_addrs_8616,
    _list_has_global_update_assignment_for_insn_8616,
    _node_has_instruction_address_8616,
)
from .real_mode_linear_statement_prunes import (
    _insertion_point_has_global_update_assignment_8616,
    _insertion_point_has_stack_move_assignment_8616,
    _is_same_stack_move_assignment_8616,
    _list_has_stack_move_assignment_8616,
    _removable_tagged_stack_move_assignment_count_8616,
)
from .real_mode_linear_tagged_replacers import _expr_reads_stack_offset_8616
from .register_reload_consumers import instruction_local_register_read_8616
from .register_variable_identity import register_cvar_name_8616 as _cvar_register_name_8616


@cython.ccall
def _direct_stack_move_first_control_addr_8616(root: StructuredAstValue, project: StructuredAstValue) -> int | None:
    cached: object
    first_control_addr: object
    node: object
    cached = getattr(root, "_inertia_direct_stack_move_first_control_addr_8616", None)
    if isinstance(cached, int):
        return cached
    if cached is False:
        return None
    first_control_addr = None
    for node in _iter_structured_c_nodes_8616(root):
        if not _is_control_statement_8616(node):
            continue
        candidate = _following_instruction_addr_in_node_8616(node, project, -1, set())
        if isinstance(candidate, int) and (first_control_addr is None or candidate < first_control_addr):
            first_control_addr = candidate
    with contextlib.suppress(Exception):
        root._inertia_direct_stack_move_first_control_addr_8616 = first_control_addr if isinstance(first_control_addr, int) else False
    return first_control_addr


@cython.ccall
def _direct_stack_move_is_before_first_control_8616(
    root: StructuredAstValue, project: StructuredAstValue, ins_addr: cython.longlong
) -> cython.bint:
    first_control_addr: object
    first_control_addr = _direct_stack_move_first_control_addr_8616(root, project)
    return first_control_addr is None or int(ins_addr) < first_control_addr


@cython.ccall
def _direct_stack_move_is_before_known_first_control_8616(
    root: StructuredAstValue, project: StructuredAstValue, ins_addr: cython.longlong
) -> cython.bint:
    first_control_addr = _direct_stack_move_first_control_addr_8616(root, project)
    return isinstance(first_control_addr, int) and int(ins_addr) < first_control_addr


@cython.ccall
def _direct_stack_move_is_before_known_precontrol_8616(
    root: StructuredAstValue, project: StructuredAstValue, function: StructuredAstValue, ins_addr: cython.longlong
) -> cython.bint:
    machine_control_addr = _direct_stack_move_first_machine_control_addr_8616(function, project, ins_addr)
    if isinstance(machine_control_addr, int):
        return int(ins_addr) < machine_control_addr
    return _direct_stack_move_is_before_known_first_control_8616(root, project, ins_addr)


@cython.ccall
def _loop_body_insertion_index_before_tagged_stack_move_8616(
    loop: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    dst_cvar: StructuredAstValue,
    source_expr: StructuredAstValue,
) -> int | None:
    """Return the first sibling read that must follow the tagged stack definition."""
    body_statements: object
    first_read_index: object
    index: object
    stmt: object
    body_statements = getattr(getattr(loop, "body", None), "statements", None)
    if not isinstance(body_statements, list):
        return None
    first_read_index = None
    for index, stmt in enumerate(tuple(body_statements)):
        direct_tagged_move = (
            isinstance(stmt, structured_c.CAssignment)
            and _is_same_stack_move_assignment_8616(stmt, dst_cvar, source_expr)
            and _node_has_instruction_address_8616(stmt, project, ins_addr)
        )
        nested_tagged_move = _removable_tagged_stack_move_assignment_count_8616(
            stmt,
            project,
            ins_addr,
            dst_cvar,
            source_expr,
        )
        if direct_tagged_move or nested_tagged_move:
            return first_read_index
        if first_read_index is None and _node_reads_stack_cvar_8616(stmt, dst_cvar):
            first_read_index = index
    return None


@cython.dataclasses.dataclass
class _DoWhileBodyStartInserter8616:
    """Insert a proven loop-entry move when a binary backedge repeats it."""

    root: StructuredAstValue
    project: StructuredAstValue
    ins_addr: StructuredAstValue
    assignment: StructuredAstValue
    dst_cvar: StructuredAstValue
    source_expr: StructuredAstValue
    proven_loopback_edges: StructuredAstValue
    condition_reading_do_loop_ids: StructuredAstValue
    rendered_do_loop_ids: StructuredAstValue
    rendered_seen: StructuredAstValue
    seen: StructuredAstValue

    @cython.ccall
    def collect_rendered_do_loops(self, node: object) -> None:
        """Collect executable do loops without following compatibility fields."""
        cases: object
        pairs: object
        statements: object
        _case_value: object
        _condition: object
        attr: object
        body: object
        statement: object
        if node is None or id(node) in self.rendered_seen:
            return
        self.rendered_seen.add(id(node))
        if node.__class__.__name__ == "CDoWhileLoop" and _node_reads_stack_cvar_8616(
            getattr(node, "condition", None), self.dst_cvar
        ):
            self.rendered_do_loop_ids.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            for statement in tuple(statements):
                self.collect_rendered_do_loops(statement)
        for attr in ("body", "else_node"):
            self.collect_rendered_do_loops(getattr(node, attr, None))
        pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                self.collect_rendered_do_loops(body)
        cases = getattr(node, "cases", None)
        if cases:
            for _case_value, body in tuple(cases):
                self.collect_rendered_do_loops(body)
        self.collect_rendered_do_loops(getattr(node, "default", None))

    @cython.ccall
    def visit(self, node: object) -> cython.bint:
        """Walk the tree; a CDoWhileLoop match inserts, aborts, or recurses."""
        result: object
        if node is None or id(node) in self.seen:
            return False
        self.seen.add(id(node))
        result = self._try_do_while_insert_8616(node)
        if result is not None:
            return result
        return self._visit_children_8616(node)

    @cython.ccall
    def _repeated_prefix_count_8616(self, body_statements: StructuredAstValue) -> cython.longlong:
        """Count leading body statements already emitted for this update."""
        statement_addr: object
        tags: object
        statement: object
        repeated_prefix_count = 0
        if isinstance(body_statements, list):
            for statement in body_statements:
                tags = copy_structured_tags_8616(getattr(statement, "tags", None))
                statement_addr = tags.get("ins_addr") if tags is not None else None
                if not isinstance(statement_addr, int) and tags is not None:
                    statement_addr = tags.get("inertia_relocated_from_ins_addr")
                comparable_addr = (
                    _comparable_instruction_addr_8616(self.project, statement_addr, self.ins_addr)
                    if isinstance(statement_addr, int)
                    else None
                )
                if not isinstance(statement, structured_c.CAssignment) or not isinstance(comparable_addr, int):
                    break
                if comparable_addr > int(self.ins_addr):
                    break
                repeated_prefix_count += 1
        return repeated_prefix_count

    def _post_prefix_body_range_8616(
        self,
        body_statements: StructuredAstValue,
        repeated_prefix_count: cython.longlong,
    ) -> object:
        """Merge instruction ranges of the body tail after the repeated prefix."""
        body_ranges = tuple(
            candidate_range
            for statement in iter(
                body_statements[repeated_prefix_count:] if isinstance(body_statements, list) else ()
            )
            if (
                candidate_range := _instruction_addr_range_in_node_8616(
                    statement,
                    self.project,
                    self.ins_addr,
                    set(),
                )
            )
            is not None
        )
        return (
            (min(item[0] for item in iter(body_ranges)), max(item[1] for item in iter(body_ranges)))
            if body_ranges
            else None
        )

    def _ordered_condition_8616(
        self,
        body_range: object,
        condition_range: object,
    ) -> cython.bint:
        """Return whether the body provably precedes the tagged condition."""
        exact_edge_covers_boundary = condition_range is not None and any(
            entry <= int(self.ins_addr) < condition_range[0] and jump >= condition_range[1]
            for entry, jump in iter(self.proven_loopback_edges)
        )
        return (
            body_range is not None
            and condition_range is not None
            and self.ins_addr < condition_range[0]
            and body_range[1] <= condition_range[0]
            and exact_edge_covers_boundary
        )

    @cython.ccall
    def _unique_unmapped_condition_8616(
        self,
        node: StructuredAstValue,
        body_range: object,
        condition_range: object,
    ) -> cython.bint:
        """Return whether this is the unique do loop with an unmapped condition."""
        return (
            body_range is not None
            and condition_range is None
            and operator.eq(self.condition_reading_do_loop_ids, frozenset({id(node)}))
            and self.ins_addr <= body_range[1]
        )

    @cython.ccall
    def _try_do_while_insert_8616(self, node: StructuredAstValue) -> bool | None:
        """Try inserting at a do-while body start; None means keep walking."""
        body: object
        body_range: object
        body_statements: object
        condition: object
        body = getattr(node, "body", None)
        condition = getattr(node, "condition", None)
        if not (body is not None and condition is not None and node.__class__.__name__ == "CDoWhileLoop"):
            return None
        body_statements = getattr(body, "statements", None)
        repeated_prefix_count = self._repeated_prefix_count_8616(body_statements)
        body_range = self._post_prefix_body_range_8616(body_statements, repeated_prefix_count)
        condition_range = _instruction_addr_range_in_node_8616(
            condition, self.project, self.ins_addr, set()
        )
        ordered_condition = self._ordered_condition_8616(body_range, condition_range)
        unique_unmapped_condition = self._unique_unmapped_condition_8616(
            node, body_range, condition_range
        )
        self._debug_do_while_refusal_8616(
            node, condition, body_range, condition_range, ordered_condition, unique_unmapped_condition
        )
        if not (
            body_range is not None
            and isinstance(body_statements, list)
            and (ordered_condition or unique_unmapped_condition)
            and _node_reads_stack_cvar_8616(condition, self.dst_cvar)
        ):
            return None
        insertion_index = repeated_prefix_count
        if _insertion_point_has_stack_move_assignment_8616(
            body_statements,
            insertion_index,
            self.dst_cvar,
            self.source_expr,
        ):
            self.root._inertia_stack_mov_assignment_already_present_8616 = True
            return False
        self._debug_do_while_insert_8616(body_range, condition_range)
        body_statements.insert(insertion_index, self.assignment)
        return True

    @cython.ccall
    def _debug_do_while_refusal_8616(
        self,
        node: StructuredAstValue,
        condition: StructuredAstValue,
        body_range: object,
        condition_range: object,
        ordered_condition: cython.bint,
        unique_unmapped_condition: cython.bint,
    ) -> None:
        """Emit optional debug noise when a do-while match is refused."""
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE") and not (
            ordered_condition or unique_unmapped_condition
        ):
            log.warning(
                "[direct-stack-mov-insert-do-body-start] refuse ins=%#x loop=%#x loops=%d "
                "body_range=%r condition_range=%r reads_dst=%s",
                self.ins_addr,
                id(node),
                len(self.condition_reading_do_loop_ids),
                body_range,
                condition_range,
                _node_reads_stack_cvar_8616(condition, self.dst_cvar),
            )

    @cython.ccall
    def _debug_do_while_insert_8616(
        self,
        body_range: object,
        condition_range: object,
    ) -> None:
        """Emit optional debug noise for a do-while insertion."""
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            condition_min = condition_range[0] if condition_range is not None else -1
            log.warning(
                "[direct-stack-mov-insert-do-body-start] insert ins=%#x body_min=%#x "
                "cond_min=%#x dst=%s source=%s",
                self.ins_addr,
                body_range[0] if body_range is not None else -1,
                condition_min,
                _stack_cvar_identity_8616(self.dst_cvar),
                _stack_cvar_identity_8616(self.source_expr),
            )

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


@cython.dataclasses.dataclass
class _LoopBodyStartInserter8616:
    """Insert a proven stack effect at the matching structured loop boundary."""

    root: StructuredAstValue
    project: StructuredAstValue
    ins_addr: StructuredAstValue
    assignment: StructuredAstValue
    dst_cvar: StructuredAstValue
    source_expr: StructuredAstValue
    proven_loopback_edges: StructuredAstValue
    repeated_sequence_entry: StructuredAstValue
    seen: StructuredAstValue
    best_untagged_tail: StructuredAstValue = None

    def _body_has_loopback_to_update_8616(self, body_range: object) -> cython.bint:
        """Return whether the loop body provably jumps back to the update."""
        start, end = body_range
        if not isinstance(start, int) or not isinstance(end, int) or end < start:
            return False
        if self.proven_loopback_edges:
            return any(
                entry <= int(self.ins_addr) < start and jump >= end
                for entry, jump in iter(self.proven_loopback_edges)
            )
        return self._bytes_jump_back_to_update_8616(start, end)

    @cython.ccall
    def _bytes_jump_back_to_update_8616(self, start: cython.longlong, end: cython.longlong) -> cython.bint:
        """Disassemble the body range looking for a jump back to the update."""
        item: object
        try:
            code = bytes(self.project.loader.memory.load(start, min(max(end - start + 8, 1), 0x200)))
            capstone = self.project.arch.capstone
        except Exception:
            return False
        target_addrs = _candidate_ins_addrs_8616(self.project, int(self.ins_addr))
        try:
            insns = tuple(capstone.disasm(code, start))
        except Exception:
            return False
        for item in insns:
            if self._insn_jumps_to_update_8616(item, start, end, target_addrs):
                return True
        return False

    @staticmethod
    def _insn_jumps_to_update_8616(
        item: StructuredAstValue, start: cython.longlong, end: cython.longlong, target_addrs: StructuredAstValue
    ) -> cython.bint:
        """Return whether one disassembled instruction jumps to the update."""
        addr: object
        target: object
        addr = getattr(item, "address", None)
        if not isinstance(addr, int) or addr < start or addr > end + 8:
            return False
        if str(getattr(item, "mnemonic", "") or "").lower() not in {"jmp", "ljmp"}:
            return False
        operands = _boundary_tuple_8616(getattr(item, "operands", ()) or ())
        if len(operands) != 1 or operator.ne(int(getattr(operands[0], "type", -1)), X86_OP_IMM):
            return False
        target = getattr(operands[0], "imm", None)
        return isinstance(target, int) and int(target) in target_addrs

    @cython.ccall
    def _mark_already_present_8616(self) -> cython.bint:
        """Record that an equivalent update already exists at the point."""
        self.root._inertia_stack_update_assignment_already_present_8616 = True
        return False

    @cython.ccall
    def _insert_body_start_8616(
        self,
        body_statements: object,
        insert_index: cython.longlong,
        debug_message: object,
        debug_values: object,
    ) -> cython.bint:
        """Insert at a proven body position after checking for an existing update."""
        if _insertion_point_has_stack_move_assignment_8616(
            body_statements,
            insert_index,
            self.dst_cvar,
            self.source_expr,
        ):
            return self._mark_already_present_8616()
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                debug_message,
                *debug_values,
                _stack_cvar_identity_8616(self.dst_cvar),
            )
        body_statements.insert(insert_index, self.assignment)
        return True

    @cython.ccall
    def visit(self, node: object, depth: cython.longlong = 0) -> cython.bint:
        """Find a loop body start or tail insertion point for a proven stack update."""
        body: object
        body_statements: object
        condition: object
        result: object
        if node is None or id(node) in self.seen:
            return False
        self.seen.add(id(node))
        body = getattr(node, "body", None)
        condition = getattr(node, "condition", None)
        body_statements = getattr(body, "statements", None)
        if body is not None and condition is not None and node.__class__.__name__ != "CDoWhileLoop":
            body_range = _instruction_addr_range_in_node_8616(body, self.project, self.ins_addr, set())
            condition_range = _instruction_addr_range_in_node_8616(condition, self.project, self.ins_addr, set())
            self._debug_loop_ranges_8616(node, condition_range, body_range)
            result = self._try_tagged_loop_body_8616(body_statements, body_range, condition_range)
            if result is None:
                result = self._try_untagged_while_tail_8616(
                    node, body_statements, body_range, condition_range, depth
                )
            if result is None:
                result = self._try_repeated_sequence_8616(node, body_statements, depth)
            if result is None:
                result = self._try_contained_insert_8616(body_statements, body_range, depth)
            if result is not None:
                return result
        return self._visit_children_8616(node, depth)

    @cython.ccall
    def _debug_loop_ranges_8616(
        self,
        node: StructuredAstValue,
        condition_range: object,
        body_range: object,
    ) -> None:
        """Emit optional debug noise for loop range matching."""
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                "[direct-stack-update-loop-body-start-check] ins=%#x loop=%s cond_range=%s body_range=%s dst=%s",
                self.ins_addr,
                node.__class__.__name__,
                condition_range,
                body_range,
                _stack_cvar_identity_8616(self.dst_cvar),
            )

    @cython.ccall
    def _try_tagged_loop_body_8616(
        self,
        body_statements: StructuredAstValue,
        body_range: object,
        condition_range: object,
    ) -> bool | None:
        """Insert at the start/tail of a tagged loop body spanning the update."""
        if not (
            isinstance(body_statements, list)
            and body_range is not None
            and condition_range is not None
            and condition_range[1] < int(self.ins_addr) < body_range[0]
        ):
            return None
        insert_index = (
            0
            if self.repeated_sequence_entry
            else len(body_statements) if self._body_has_loopback_to_update_8616(body_range) else 0
        )
        return self._insert_body_start_8616(
            body_statements,
            insert_index,
            "[direct-stack-update-insert-loop-body] insert ins=%#x index=%d "
            "cond_max=%#x body_min=%#x dst=%s",
            (self.ins_addr, insert_index, condition_range[1], body_range[0]),
        )

    @cython.ccall
    def _try_untagged_while_tail_8616(
        self,
        node: StructuredAstValue,
        body_statements: StructuredAstValue,
        body_range: object,
        condition_range: object,
        depth: cython.longlong,
    ) -> bool | None:
        """Handle while(true)-style loops without a tagged condition range."""
        if not (
            node.__class__.__name__ == "CWhileLoop"
            and isinstance(body_statements, list)
            and body_range is not None
            and condition_range is None
        ):
            return None
        if int(self.ins_addr) < body_range[0] and self._body_has_loopback_to_update_8616(body_range):
            insert_index = 0 if self.repeated_sequence_entry else len(body_statements)
            if _insertion_point_has_stack_move_assignment_8616(
                body_statements,
                insert_index,
                self.dst_cvar,
                self.source_expr,
            ):
                return self._mark_already_present_8616()
            body_statements.insert(insert_index, self.assignment)
            return True
        # Guard-style while(true) loops often have no tagged condition; the
        # body guard ranges still prove the nearest following stack update
        # belongs at the loop tail before the implicit loopback.
        gap = int(self.ins_addr) - int(body_range[1])
        if 0 < gap <= 16:
            candidate = (gap, depth, body_statements, len(body_statements))
            if (
                self.best_untagged_tail is None
                or gap < self.best_untagged_tail[0]
                or (operator.eq(gap, self.best_untagged_tail[0]) and depth > self.best_untagged_tail[1])
            ):
                self.best_untagged_tail = candidate
        return None

    @cython.ccall
    def _try_repeated_sequence_8616(
        self,
        node: StructuredAstValue,
        body_statements: StructuredAstValue,
        depth: cython.longlong,
    ) -> bool | None:
        """Prefer the deepest matching loop for repeated sequence entries."""
        read_before_definition_index: object
        stmt: object
        if not (
            self.repeated_sequence_entry
            and self.proven_loopback_edges
            and isinstance(body_statements, list)
        ):
            return None
        # Prefer the deepest matching loop. The exact tagged definition
        # and typed stack read below prevent scope- or name-based hoists.
        for stmt in tuple(body_statements):
            if self.visit(stmt, depth + 1):
                return True
        read_before_definition_index = _loop_body_insertion_index_before_tagged_stack_move_8616(
            node,
            self.project,
            self.ins_addr,
            self.dst_cvar,
            self.source_expr,
        )
        if read_before_definition_index is None:
            return None
        return self._insert_body_start_8616(
            body_statements,
            read_before_definition_index,
            "[direct-stack-update-insert-before-read] insert ins=%#x index=%d dst=%s",
            (self.ins_addr, read_before_definition_index),
        )

    @cython.ccall
    def _try_contained_insert_8616(
        self,
        body_statements: StructuredAstValue,
        body_range: object,
        depth: cython.longlong,
    ) -> bool | None:
        """Insert before the next tagged statement inside the containing loop."""
        index: object
        stmt: object
        if not (
            isinstance(body_statements, list)
            and body_range is not None
            and body_range[0] <= int(self.ins_addr) <= body_range[1]
        ):
            return None
        for stmt in tuple(body_statements):
            if self.visit(stmt, depth + 1):
                return True
        for index, stmt in enumerate(tuple(body_statements)):
            stmt_addr = _following_instruction_addr_in_node_8616(stmt, self.project, self.ins_addr, set())
            if isinstance(stmt_addr, int) and stmt_addr > int(self.ins_addr):
                return self._insert_body_start_8616(
                    body_statements,
                    index,
                    "[direct-stack-update-insert-loop-contained] insert ins=%#x stmt_addr=%#x dst=%s",
                    (self.ins_addr, stmt_addr),
                )
        return None

    @cython.ccall
    def _visit_children_8616(self, node: StructuredAstValue, depth: cython.longlong) -> cython.bint:
        """Recurse into statements, loop bodies, else branches, and pairs."""
        child: object
        pairs: object
        statements: object
        _condition: object
        attr: object
        guarded_body: object
        stmt: object
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            for stmt in tuple(statements):
                if self.visit(stmt, depth + 1):
                    return True
        for attr in ("body", "else_node", "initializer", "iterator", "iteration"):
            with contextlib.suppress(Exception):
                child = getattr(node, attr, None)
            if child is not None and self.visit(child, depth + 1):
                return True
        pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, guarded_body in tuple(pairs):
                if self.visit(guarded_body, depth + 1):
                    return True
        return False


@cython.ccall
def _insert_at_loop_body_start_after_condition_8616(
    root: StructuredAstValue,
    project: StructuredAstValue,
    ins_addr: cython.longlong,
    assignment: StructuredAstValue,
    *,
    proven_loopback_edges: object = (),
    repeated_sequence_entry: cython.bint = False,
) -> cython.bint:
    """Insert a proven stack effect at the matching structured loop boundary."""
    inserter = _LoopBodyStartInserter8616(
        root=root,
        project=project,
        ins_addr=ins_addr,
        assignment=assignment,
        dst_cvar=getattr(assignment, "lhs", None),
        source_expr=getattr(assignment, "rhs", None),
        proven_loopback_edges=proven_loopback_edges,
        repeated_sequence_entry=repeated_sequence_entry,
        seen=set(),
    )
    if inserter.visit(root):
        return True
    if inserter.best_untagged_tail is None:
        return False
    _gap, _depth, body_statements, insert_index = inserter.best_untagged_tail
    if _insertion_point_has_stack_move_assignment_8616(
        body_statements, insert_index, inserter.dst_cvar, inserter.source_expr
    ):
        root._inertia_stack_update_assignment_already_present_8616 = True
        return False
    body_statements.insert(insert_index, assignment)
    return True


_FOLLOWING_ADDR_CHILD_ATTRS_8616 = (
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
    "iftrue",
    "iffalse",
    "iteration",
    "iterator",
    "body",
    "else_node",
)


@cython.ccall
def _consider_following_addr_8616(
    value: StructuredAstValue,
    best: object,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    seen: object,
) -> int | None:
    """Fold one child candidate into the current best following address."""
    candidate = _following_instruction_addr_in_node_8616(value, project, ins_addr, seen)
    if isinstance(candidate, int) and (best is None or candidate < best):
        return candidate
    return best


@cython.ccall
def _following_addr_in_attrs_8616(
    node: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    seen: object,
    best: int | None,
) -> int | None:
    """Scan child-bearing attributes for nearer following addresses."""
    value: object
    attr: object
    item: object
    for attr in _FOLLOWING_ADDR_CHILD_ATTRS_8616:
        if not hasattr(node, attr):
            continue
        with contextlib.suppress(Exception):
            value = getattr(node, attr)
        if isinstance(value, (list, tuple)):
            for item in tuple(value):
                best = _consider_following_addr_8616(item, best, project, ins_addr, seen)
        elif value is not None:
            best = _consider_following_addr_8616(value, best, project, ins_addr, seen)
    return best


@cython.ccall
def _following_instruction_addr_in_node_8616(
    node: object, project: AngrProjectValue, ins_addr: cython.longlong, seen: object
) -> int | None:
    condition_and_nodes: object
    body: object
    condition: object
    if node is None or id(node) in seen:
        return None
    seen.add(id(node))
    best = _statement_instruction_addr_8616(node, project, ins_addr)
    if not isinstance(best, int) or best <= ins_addr:
        best = None
    best = _following_addr_in_attrs_8616(node, project, ins_addr, seen, best)
    condition_and_nodes = getattr(node, "condition_and_nodes", None)
    if condition_and_nodes:
        for condition, body in tuple(condition_and_nodes):
            best = _consider_following_addr_8616(condition, best, project, ins_addr, seen)
            best = _consider_following_addr_8616(body, best, project, ins_addr, seen)
    return best


@cython.dataclasses.dataclass
class _InsertBeforeNearestFollowingTagged8616:
    """Find and use the nearest following tagged statement eligible for insertion."""

    root: StructuredAstValue
    project: StructuredAstValue
    ins_addr: StructuredAstValue
    ignore_existing_assignment: StructuredAstValue
    prefer_loop_container: StructuredAstValue
    dst_cvar: StructuredAstValue
    source_expr: StructuredAstValue
    seen: StructuredAstValue
    best: StructuredAstValue = None

    @cython.ccall
    def visit(self, node: object, depth: cython.longlong) -> None:
        """Find the nearest following tagged statement eligible for insertion."""
        statements: object
        if node is None or id(node) in self.seen:
            return
        self.seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list) and self._visit_statements_8616(statements, depth):
            return
        self._visit_control_links_8616(node, depth)

    @cython.ccall
    def _visit_statements_8616(self, statements: object, depth: cython.longlong) -> cython.bint:
        """Score each statement and stop early when the update already exists."""
        index: object
        stmt: object
        if not self.ignore_existing_assignment and _list_has_stack_move_assignment_8616(
            statements, self.dst_cvar, self.source_expr
        ):
            self.root._inertia_stack_mov_assignment_already_present_8616 = True
            return True
        for index, stmt in enumerate(tuple(statements)):
            stmt_addr = _following_instruction_addr_in_node_8616(stmt, self.project, self.ins_addr, set())
            if isinstance(stmt_addr, int):
                distance = stmt_addr - self.ins_addr
                if distance > 0:
                    stmt_is_loop = isinstance(
                        stmt,
                        (structured_c.CForLoop, structured_c.CWhileLoop, structured_c.CDoWhileLoop),
                    )
                    self._update_best_8616(distance, depth, statements, index, stmt_is_loop)
            self.visit(stmt, depth + 1)
        return False

    @cython.ccall
    def _update_best_8616(
        self,
        distance: cython.longlong,
        depth: cython.longlong,
        statements: object,
        index: cython.longlong,
        stmt_is_loop: cython.bint,
    ) -> None:
        """Replace the best insertion point when this candidate is nearer."""
        replace_best = self.best is None or distance < self.best[0]
        if self.best is not None and operator.eq(distance, self.best[0]):
            best_is_loop = self.best[4]
            replace_best = depth > self.best[1]
            if self.prefer_loop_container and best_is_loop and not stmt_is_loop:
                replace_best = False
            elif self.prefer_loop_container and stmt_is_loop and depth > self.best[1]:
                replace_best = True
        if replace_best:
            self.best = (distance, depth, statements, index, stmt_is_loop)

    @cython.ccall
    def _visit_control_links_8616(self, node: StructuredAstValue, depth: cython.longlong) -> None:
        """Recurse into loop bodies, else branches, and condition/body pairs."""
        child: object
        pairs: object
        _condition: object
        attr: object
        body: object
        for attr in ("body", "else_node", "initializer", "iterator", "iteration"):
            with contextlib.suppress(Exception):
                child = getattr(node, attr, None)
            if child is not None:
                self.visit(child, depth + 1)
        for attr in ("condition_and_nodes",):
            with contextlib.suppress(Exception):
                pairs = getattr(node, attr, None)
            if not pairs:
                continue
            for _condition, body in tuple(pairs):
                self.visit(body, depth + 1)


@cython.ccall
def _insert_before_nearest_following_tagged_statement_8616(
    root: StructuredAstValue,
    project: StructuredAstValue,
    ins_addr: cython.longlong,
    assignment: StructuredAstValue,
    *,
    ignore_existing_assignment: cython.bint = False,
    prefer_loop_container: cython.bint = False,
) -> cython.bint:
    visitor = _InsertBeforeNearestFollowingTagged8616(
        root=root,
        project=project,
        ins_addr=ins_addr,
        ignore_existing_assignment=ignore_existing_assignment,
        prefer_loop_container=prefer_loop_container,
        dst_cvar=getattr(assignment, "lhs", None),
        source_expr=getattr(assignment, "rhs", None),
        seen=set(),
    )
    visitor.visit(root, 0)
    if visitor.best is None:
        return False
    _distance, _depth, statements, index, _stmt_is_loop = visitor.best
    if _insertion_point_has_stack_move_assignment_8616(statements, index, visitor.dst_cvar, visitor.source_expr):
        root._inertia_stack_mov_assignment_already_present_8616 = True
        return False
    statements.insert(index, assignment)
    return True


_NODE_READ_CHILD_ATTRS_8616 = (
    "condition",
    "cond",
    "lhs",
    "rhs",
    "operand",
    "expr",
    "variable",
    "index",
    "iftrue",
    "iffalse",
    "body",
    "else_node",
    "args",
    "operands",
    "statements",
)


def _scan_node_value_reads_leaf_8616(
    value: StructuredAstValue,
    leaf_pred: StructuredAstValue,
    seen: object,
) -> cython.bint:
    """Scan a child attribute value (scalar, list, or nested tuple) for a leaf read."""
    if isinstance(value, (list, tuple)):
        return any(
            _scan_node_value_reads_leaf_8616(item, leaf_pred, seen) for item in builtins.iter(tuple(value))
        )
    return _node_reads_leaf_8616(value, leaf_pred, seen=seen)


@cython.ccall
def _node_attrs_read_leaf_8616(
    node: StructuredAstValue,
    leaf_pred: StructuredAstValue,
    seen: object,
) -> cython.bint:
    """Scan the known child-bearing attributes for a leaf read."""
    value: object
    attr: object
    for attr in _NODE_READ_CHILD_ATTRS_8616:
        value = None
        with contextlib.suppress(Exception):
            value = getattr(node, attr, None)
        if _scan_node_value_reads_leaf_8616(value, leaf_pred, seen):
            return True
    return False


@cython.ccall
def _node_reads_leaf_8616(
    node: object,
    leaf_pred: StructuredAstValue,
    *,
    seen: object = None,
) -> cython.bint:
    """Return whether a structured-C node reads a leaf matching the predicate."""
    if node is None:
        return False
    if seen is None:
        seen = set()
    node_id = id(node)
    if node_id in seen:
        return False
    seen.add(node_id)
    if isinstance(node, structured_c.CVariable):
        return bool(leaf_pred(node))
    if isinstance(node, structured_c.CAssignment):
        return _node_reads_leaf_8616(node.rhs, leaf_pred, seen=seen)
    if not type(node).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
        return False
    if _node_attrs_read_leaf_8616(node, leaf_pred, seen):
        return True
    return _node_pairs_read_leaf_8616(node, leaf_pred, seen)


@cython.ccall
def _node_pairs_read_leaf_8616(
    node: StructuredAstValue,
    leaf_pred: StructuredAstValue,
    seen: object,
) -> cython.bint:
    """Scan condition/body pairs for a leaf read."""
    pairs: object
    body: object
    condition: object
    pairs = None
    with contextlib.suppress(Exception):
        pairs = getattr(node, "condition_and_nodes", None)
    if not pairs:
        return False
    for condition, body in tuple(pairs):
        if _node_reads_leaf_8616(condition, leaf_pred, seen=seen) or _node_reads_leaf_8616(
            body,
            leaf_pred,
            seen=seen,
        ):
            return True
    return False


def _node_reads_stack_cvar_8616(
    node: StructuredAstValue, target_cvar: StructuredAstValue, *, seen: object = None
) -> cython.bint:
    return _node_reads_leaf_8616(
        node, lambda leaf: _same_stack_cvar_8616(leaf, target_cvar), seen=seen
    )


def _node_reads_generated_stack_cvar_name_8616(
    node: StructuredAstValue, target_cvar: StructuredAstValue, *, seen: object = None
) -> cython.bint:
    target_names = _generated_stack_cvar_names_8616(target_cvar)
    if not target_names:
        return False
    return _node_reads_leaf_8616(
        node, lambda leaf: bool(target_names & _structured_cvar_names_8616(leaf)), seen=seen
    )


@cython.ccall
def _same_register_cvar_name_8616(node: StructuredAstValue, reg_name: object) -> cython.bint:
    return bool(operator.eq(_cvar_register_name_8616(node), reg_name))


_REGISTER_READ_CHILD_ATTRS_8616 = (
    "condition",
    "cond",
    "lhs",
    "rhs",
    "operand",
    "expr",
    "iftrue",
    "iffalse",
    "body",
    "else_node",
    "args",
    "operands",
    "statements",
)


def _scan_register_name_value_8616(
    value: StructuredAstValue,
    reg_name: object,
    seen: object,
    memo: object,
) -> cython.bint:
    """Scan a child attribute value for a register read, memoizing shared subtrees."""
    if isinstance(value, (list, tuple)):
        return any(
            _scan_register_name_value_8616(item, reg_name, seen, memo) for item in builtins.iter(tuple(value))
        )
    return _node_reads_register_name_8616(value, reg_name, seen=seen, memo=memo)


@cython.ccall
def _register_name_attrs_read_8616(
    node: StructuredAstValue,
    reg_name: object,
    seen: object,
    memo: object,
) -> cython.bint:
    """Scan the register-reader child attributes for a register read."""
    value: object
    attr: object
    for attr in _REGISTER_READ_CHILD_ATTRS_8616:
        value = None
        with contextlib.suppress(Exception):
            value = getattr(node, attr, None)
        if _scan_register_name_value_8616(value, reg_name, seen, memo):
            return True
    return False


def _register_name_pairs_read_8616(
    node: StructuredAstValue,
    reg_name: object,
    seen: object,
    memo: object,
) -> cython.bint:
    """Scan condition/body pairs for a register read."""
    pairs: object
    pairs = None
    with contextlib.suppress(Exception):
        pairs = getattr(node, "condition_and_nodes", None)
    if not pairs:
        return False
    return any(
        _node_reads_register_name_8616(condition, reg_name, seen=seen, memo=memo)
        or _node_reads_register_name_8616(body, reg_name, seen=seen, memo=memo)
        for condition, body in builtins.iter(tuple(pairs))
    )


@cython.ccall
def _node_reads_register_name_8616(
    node: object,
    reg_name: object,
    *,
    seen: object = None,
    memo: object = None,
) -> cython.bint:
    """Return whether one C-AST node reads a register, memoizing shared subtrees."""
    if node is None:
        return False
    if seen is None:
        seen = set()
    node_id = id(node)
    if memo is not None and node_id in memo:
        return memo[node_id]
    if node_id in seen:
        return False
    seen.add(node_id)
    if isinstance(node, structured_c.CVariable):
        result = _same_register_cvar_name_8616(node, reg_name)
    elif isinstance(node, structured_c.CAssignment):
        result = _node_reads_register_name_8616(node.rhs, reg_name, seen=seen, memo=memo)
    elif not type(node).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
        result = False
    else:
        result = _register_name_attrs_read_8616(node, reg_name, seen, memo) or _register_name_pairs_read_8616(
            node, reg_name, seen, memo
        )
    if memo is not None:
        memo[node_id] = result
    return result


@cython.ccall
def _is_same_register_move_assignment_8616(
    stmt: StructuredAstValue, reg_name: object, source_expr: StructuredAstValue
) -> cython.bint:
    return (
        isinstance(stmt, structured_c.CAssignment)
        and _same_register_cvar_name_8616(getattr(stmt, "lhs", None), reg_name)
        and _same_stack_move_rhs_8616(getattr(stmt, "rhs", None), source_expr)
    )


@cython.ccall
def _insertion_point_has_register_move_assignment_8616(
    statements: object,
    insert_index: cython.longlong,
    reg_name: object,
    source_expr: StructuredAstValue,
) -> cython.bint:
    if insert_index > 0 and _is_same_register_move_assignment_8616(statements[insert_index - 1], reg_name, source_expr):
        return True
    return bool(insert_index < len(statements) and _is_same_register_move_assignment_8616(statements[insert_index], reg_name, source_expr))


@cython.dataclasses.dataclass
class _InsertBeforeFirstRegisterUse8616:
    """Place a proven reload only at a consumer carrying its instruction origin."""

    reg_name: StructuredAstValue
    register_width: StructuredAstValue
    project: StructuredAstValue
    ins_addr: StructuredAstValue
    root: StructuredAstValue
    source_expr: StructuredAstValue
    codegen: StructuredAstValue
    seen: StructuredAstValue

    @cython.ccall
    def visit(self, node: object) -> cython.bint:
        """Keep unrelated earlier reads intact when a register name is reused."""
        statements: object
        if node is None or id(node) in self.seen:
            return False
        self.seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list) and self._visit_statements_8616(statements):
            return True
        return self._visit_control_links_8616(node)

    @cython.ccall
    def _visit_statements_8616(self, statements: object) -> cython.bint:
        """Insert before the first statement that reads the register at this instruction."""
        cvar: object
        nested_statements: object
        index: object
        stmt: object
        for index, stmt in enumerate(tuple(statements)):
            nested_statements = getattr(stmt, "statements", None)
            if (
                isinstance(stmt, (structured_c.CForLoop, structured_c.CWhileLoop, structured_c.CDoWhileLoop))
                or isinstance(nested_statements, list)
            ) and self.visit(stmt):
                return True
            cvar = (
                instruction_local_register_read_8616(stmt, self.reg_name, self.register_width)
                if _node_has_instruction_address_8616(stmt, self.project, self.ins_addr)
                else None
            )
            if cvar is not None:
                if _insertion_point_has_register_move_assignment_8616(
                    statements, index, self.reg_name, self.source_expr
                ):
                    self.root._inertia_stack_mov_assignment_already_present_8616 = True
                    return True
                assignment = structured_c.CAssignment(
                    cvar, self.source_expr, codegen=self.codegen, tags={"ins_addr": self.ins_addr}
                )
                statements.insert(index, assignment)
                return True
            if self.visit(stmt):
                return True
        return False

    @cython.ccall
    def _visit_control_links_8616(self, node: StructuredAstValue) -> cython.bint:
        """Recurse into bodies, else branches, and condition/body pairs."""
        child: object
        pairs: object
        _condition: object
        attr: object
        body: object
        for attr in ("body", "else_node"):
            child = None
            with contextlib.suppress(Exception):
                child = getattr(node, attr, None)
            if self.visit(child):
                return True
        pairs = None
        with contextlib.suppress(Exception):
            pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                if self.visit(body):
                    return True
        return False


@cython.ccall
def _insert_before_first_register_cvar_use_8616(
    root: StructuredAstValue, reg_name: object, source_expr: StructuredAstValue, codegen: StructuredAstValue,
    *, project: AngrProjectValue, ins_addr: cython.longlong, register_width: cython.longlong,
) -> cython.bint:
    """Place a proven reload only at a consumer carrying its instruction origin."""
    visitor = _InsertBeforeFirstRegisterUse8616(
        reg_name=reg_name,
        register_width=register_width,
        project=project,
        ins_addr=ins_addr,
        root=root,
        source_expr=source_expr,
        codegen=codegen,
        seen=set(),
    )
    return visitor.visit(root)


@cython.dataclasses.dataclass
class _InsertBeforeFirstStackUse8616:
    """Closure-state walker extracted from a nested `visit`-style def."""

    assignment: StructuredAstValue
    dst_cvar: StructuredAstValue
    ignore_existing_assignment: StructuredAstValue
    prefer_outer_control_read: StructuredAstValue
    root: StructuredAstValue
    seen: StructuredAstValue
    source_expr: StructuredAstValue

    @cython.ccall
    def visit(self, node: object, path: object = "root") -> cython.bint:
        """Insert a stack assignment before the first visible stack read."""
        statements: object
        if node is None or id(node) in self.seen:
            return False
        self.seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list) and self._visit_statements_8616(node, statements, path):
            return True
        return self._visit_control_links_8616(node, path)

    @cython.ccall
    def _visit_statements_8616(
        self,
        node: StructuredAstValue,
        statements: object,
        path: object,
    ) -> cython.bint:
        """Scan a statement list for the first readable stack-cvar use point."""
        condition_and_nodes: object
        nested_statements: object
        index: object
        stmt: object
        if not self.ignore_existing_assignment and _list_has_stack_move_assignment_8616(
            statements, self.dst_cvar, self.source_expr
        ):
            self.root._inertia_stack_mov_assignment_already_present_8616 = True
            return True
        for index, stmt in enumerate(tuple(statements)):
            item_path = f"{path}.{index}"
            nested_statements = getattr(stmt, "statements", None)
            condition_and_nodes = getattr(stmt, "condition_and_nodes", None)
            if isinstance(
                stmt, (structured_c.CForLoop, structured_c.CWhileLoop, structured_c.CDoWhileLoop)
            ) and self.visit(stmt, item_path):
                return True
            if condition_and_nodes:
                if self._visit_condition_stmt_8616(statements, index, item_path, stmt, condition_and_nodes):
                    return True
                continue
            if isinstance(nested_statements, list) and self.visit(stmt, item_path):
                return True
            if _node_reads_stack_cvar_8616(stmt, self.dst_cvar) or _node_reads_generated_stack_cvar_name_8616(
                stmt,
                self.dst_cvar,
            ):
                if self._try_insert_at_index_8616(statements, index, item_path, stmt):
                    return True
            elif self.visit(stmt, item_path):
                return True
        return False

    @cython.ccall
    def _visit_condition_stmt_8616(
        self,
        statements: object,
        index: cython.longlong,
        item_path: object,
        stmt: StructuredAstValue,
        condition_and_nodes: StructuredAstValue,
    ) -> cython.bint:
        """Handle a condition-paired statement: insert before a reading condition or recurse."""
        if self._condition_reads_dst_8616(stmt, condition_and_nodes):
            return self._try_insert_at_index_8616(statements, index, item_path, stmt)
        return self.visit(stmt, item_path)

    def _condition_reads_dst_8616(self, stmt: StructuredAstValue, condition_and_nodes: StructuredAstValue) -> cython.bint:
        """Check whether the paired conditions or the statement read the target cvar."""
        return any(
            _node_reads_stack_cvar_8616(condition, self.dst_cvar)
            or _node_reads_generated_stack_cvar_name_8616(condition, self.dst_cvar)
            for condition, _body in builtins.iter(tuple(condition_and_nodes))
            if condition is not None
        ) or (
            self.prefer_outer_control_read
            and (
                _node_reads_stack_cvar_8616(stmt, self.dst_cvar)
                or _node_reads_generated_stack_cvar_name_8616(stmt, self.dst_cvar)
            )
        )

    @cython.ccall
    def _try_insert_at_index_8616(
        self,
        statements: object,
        index: cython.longlong,
        item_path: object,
        stmt: StructuredAstValue,
    ) -> cython.bint:
        """Insert the assignment at ``index`` unless an identical store already sits there."""
        if _insertion_point_has_stack_move_assignment_8616(statements, index, self.dst_cvar, self.source_expr):
            self.root._inertia_stack_mov_assignment_already_present_8616 = True
            return True
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                "[direct-stack-mov-insert] stack before first use path=%s stmt=%s dst=%s",
                item_path,
                type(stmt).__name__,
                _stack_cvar_identity_8616(self.dst_cvar),
            )
        statements.insert(index, self.assignment)
        return True

    @cython.ccall
    def _visit_control_links_8616(self, node: StructuredAstValue, path: object) -> cython.bint:
        """Recurse into loop bodies, else branches, and condition/body pairs."""
        child: object
        pairs: object
        _condition: object
        attr: object
        body: object
        pair_index: object
        for attr in ("body", "else_node"):
            child = None
            with contextlib.suppress(Exception):
                child = getattr(node, attr, None)
            if self.visit(child, f"{path}.{attr}"):
                return True
        pairs = None
        with contextlib.suppress(Exception):
            pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for pair_index, (_condition, body) in enumerate(tuple(pairs)):
                if self.visit(body, f"{path}.condition_and_nodes.{pair_index}.body"):
                    return True
        return False


@cython.ccall
def _insert_before_first_stack_cvar_use_8616(
    root: StructuredAstValue,
    assignment: StructuredAstValue,
    *,
    prefer_outer_control_read: cython.bint = False,
    ignore_existing_assignment: cython.bint = False,
) -> cython.bint:
    dst_cvar: object
    source_expr: object
    dst_cvar = getattr(assignment, "lhs", None)
    source_expr = getattr(assignment, "rhs", None)
    seen: set[cython.longlong] = set()

    visitor = _InsertBeforeFirstStackUse8616(
        assignment=assignment,
        dst_cvar=dst_cvar,
        ignore_existing_assignment=ignore_existing_assignment,
        prefer_outer_control_read=prefer_outer_control_read,
        root=root,
        seen=seen,
        source_expr=source_expr,
    )
    return visitor.visit(root)


@cython.dataclasses.dataclass
class _InsertBeforeFirstStackOffsetUse8616:
    """Closure-state walker extracted from a nested `visit`-style def."""

    assignment: StructuredAstValue
    dst_cvar: StructuredAstValue
    root: StructuredAstValue
    seen: StructuredAstValue
    source_expr: StructuredAstValue
    target_offset: StructuredAstValue

    @cython.ccall
    def visit(self, node: object) -> cython.bint:
        """Insert a stack assignment before the first read of a raw stack offset."""
        statements: object
        if node is None or id(node) in self.seen:
            return False
        self.seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list) and self._visit_statements_8616(statements):
            return True
        return self._visit_control_links_8616(node)

    @cython.ccall
    def _visit_statements_8616(self, statements: object) -> cython.bint:
        """Scan a statement list for the first offset-reading statement."""
        nested_statements: object
        index: object
        stmt: object
        if _list_has_stack_move_assignment_8616(statements, self.dst_cvar, self.source_expr):
            self.root._inertia_stack_mov_assignment_already_present_8616 = True
            return True
        for index, stmt in enumerate(tuple(statements)):
            if isinstance(
                stmt, (structured_c.CForLoop, structured_c.CWhileLoop, structured_c.CDoWhileLoop)
            ) and self.visit(stmt):
                return True
            nested_statements = getattr(stmt, "statements", None)
            if isinstance(nested_statements, list) and self.visit(stmt):
                return True
            if _expr_reads_stack_offset_8616(stmt, self.target_offset):
                if _insertion_point_has_stack_move_assignment_8616(statements, index, self.dst_cvar, self.source_expr):
                    self.root._inertia_stack_mov_assignment_already_present_8616 = True
                    return True
                statements.insert(index, self.assignment)
                return True
            if self.visit(stmt):
                return True
        return False

    @cython.ccall
    def _visit_control_links_8616(self, node: StructuredAstValue) -> cython.bint:
        """Recurse into loop bodies, else branches, and condition/body pairs."""
        child: object
        pairs: object
        _condition: object
        attr: object
        body: object
        for attr in ("body", "else_node"):
            child = None
            with contextlib.suppress(Exception):
                child = getattr(node, attr, None)
            if self.visit(child):
                return True
        pairs = None
        with contextlib.suppress(Exception):
            pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                if self.visit(body):
                    return True
        return False


@cython.ccall
def _insert_before_first_stack_offset_use_8616(
    root: StructuredAstValue, assignment: StructuredAstValue, target_offset: cython.longlong
) -> cython.bint:
    dst_cvar: object
    source_expr: object
    dst_cvar = getattr(assignment, "lhs", None)
    source_expr = getattr(assignment, "rhs", None)
    seen: set[cython.longlong] = set()

    visitor = _InsertBeforeFirstStackOffsetUse8616(
        assignment=assignment,
        dst_cvar=dst_cvar,
        root=root,
        seen=seen,
        source_expr=source_expr,
        target_offset=target_offset,
    )
    return visitor.visit(root)


@cython.dataclasses.dataclass
class _InsertGlobalUpdateBeforeNearest8616:
    """Closure-state walker extracted from a nested `visit`-style def."""

    best: StructuredAstValue
    delta: StructuredAstValue
    dst_cvar: StructuredAstValue
    ins_addr: StructuredAstValue
    project: StructuredAstValue
    root: StructuredAstValue
    seen: StructuredAstValue

    @cython.ccall
    def visit(self, node: object, depth: cython.longlong) -> None:
        """Record the closest following tagged insertion point."""
        statements: object
        if node is None or id(node) in self.seen:
            return
        self.seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list) and self._visit_statements_8616(statements, depth):
            return
        self._visit_control_links_8616(node, depth)

    @cython.ccall
    def _visit_statements_8616(self, statements: object, depth: cython.longlong) -> cython.bint:
        """Score each statement position as a candidate insertion point."""
        index: object
        stmt: object
        if _list_has_global_update_assignment_for_insn_8616(statements, self.project, self.dst_cvar, self.delta, self.ins_addr):
            self.root._inertia_global_update_assignment_already_present_8616 = True
            return True
        for index, stmt in enumerate(tuple(statements)):
            stmt_addr = _following_instruction_addr_in_node_8616(stmt, self.project, self.ins_addr, set())
            if isinstance(stmt_addr, int):
                distance = stmt_addr - self.ins_addr
                if distance > 0 and (
                    self.best is None or distance < self.best[0] or (operator.eq(distance, self.best[0]) and depth > self.best[1])
                ):
                    self.best = (distance, depth, statements, index)
            self.visit(stmt, depth + 1)
        return False

    @cython.ccall
    def _visit_control_links_8616(self, node: StructuredAstValue, depth: cython.longlong) -> None:
        """Recurse into loop bodies, else branches, and condition/body pairs."""
        child: object
        pairs: object
        _condition: object
        attr: object
        body: object
        for attr in ("body", "else_node", "initializer", "iterator", "iteration"):
            with contextlib.suppress(Exception):
                child = getattr(node, attr, None)
            if child is not None:
                self.visit(child, depth + 1)
        with contextlib.suppress(Exception):
            pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                self.visit(body, depth + 1)


@cython.ccall
def _insert_global_update_before_nearest_following_tagged_statement_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    assignment: StructuredAstValue,
    *,
    delta: cython.longlong,
) -> cython.bint:
    dst_cvar: object
    best: object = None
    dst_cvar = getattr(assignment, "lhs", None)
    seen: set[cython.longlong] = set()

    visitor = _InsertGlobalUpdateBeforeNearest8616(
        best=best,
        delta=delta,
        dst_cvar=dst_cvar,
        ins_addr=ins_addr,
        project=project,
        root=root,
        seen=seen,
    )
    visitor.visit(root, 0)
    if visitor.best is None:
        return False
    _distance, _depth, statements, index = visitor.best
    if _insertion_point_has_global_update_assignment_8616(statements, index, project, dst_cvar, delta, ins_addr):
        root._inertia_global_update_assignment_already_present_8616 = True
        return False
    statements.insert(index, assignment)
    return True


@cython.dataclasses.dataclass
class _GlobalLoopCollector8616:
    """Collect loops that contain the target instruction, tracking ancestor ranges."""

    project: StructuredAstValue
    ins_addr: cython.longlong
    fact_candidates: StructuredAstValue
    loops: StructuredAstValue
    seen: StructuredAstValue
    loop_types: StructuredAstValue

    def collect(
        self,
        node: object,
        depth: cython.longlong,
        ancestors: object,
    ) -> None:
        """Collect loops through the dynamic third-party structured-C boundary."""
        loop_range: object
        _condition: object
        body: object
        statement: object
        if node is None or id(node) in self.seen:
            return
        self.seen.add(id(node))
        next_ancestors = ancestors
        if isinstance(node, self.loop_types):
            loop_range = _instruction_addr_range_in_node_8616(node, self.project, self.ins_addr)
            condition_range = _instruction_addr_range_in_node_8616(node.condition, self.project, self.ins_addr)
            if loop_range is not None and any(
                loop_range[0] <= candidate <= loop_range[1] for candidate in iter(self.fact_candidates)
            ):
                self.loops.append((depth, node, loop_range, condition_range, ancestors))
            if loop_range is not None:
                next_ancestors = (*ancestors, (loop_range, condition_range))

        if isinstance(node, structured_c.CStatements):
            for statement in tuple(node.statements):
                self.collect(statement, depth + 1, next_ancestors)
            return
        if isinstance(node, self.loop_types):
            self.collect(node.body, depth + 1, next_ancestors)
            return
        if isinstance(node, structured_c.CIfElse):
            for _condition, body in tuple(node.condition_and_nodes):
                self.collect(body, depth + 1, next_ancestors)
            self.collect(node.else_node, depth + 1, next_ancestors)


@cython.ccall
def _edge_covers_ancestor_8616(
    edge: object,
    ancestor: object,
) -> cython.bint:
    """Return whether an edge proves an ancestor rather than this loop."""
    ancestor_condition: object
    ancestor_range, ancestor_condition = ancestor
    repeated_start = ancestor_condition[0] if ancestor_condition is not None else ancestor_range[0]
    entry, jump = edge
    return entry <= repeated_start and jump >= ancestor_range[1]


def _loop_body_insertion_candidates_8616(
    body: StructuredAstValue,
    body_statements: object,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    local_edges: object,
) -> object:
    """Collect (distance, index) insertion candidates inside the loop body."""
    index: object
    statement: object
    insertion_candidates: list[tuple[cython.longlong, cython.longlong]] = []
    if isinstance(body_statements, list):
        for index, statement in enumerate(tuple(body_statements)):
            following_addr = _following_instruction_addr_in_node_8616(statement, project, ins_addr, set())
            if not isinstance(following_addr, int):
                continue
            if any(entry <= following_addr <= jump for entry, jump in iter(local_edges)):
                insertion_candidates.append((following_addr - ins_addr, index))
    else:
        following_addr = _following_instruction_addr_in_node_8616(body, project, ins_addr, set())
        if isinstance(following_addr, int) and any(
            entry <= following_addr <= jump for entry, jump in iter(local_edges)
        ):
            insertion_candidates.append((following_addr - ins_addr, 0))
    return insertion_candidates


@cython.ccall
def _insert_assignment_into_loop_body_8616(
    root: StructuredAstValue,
    loop: StructuredAstValue,
    body: StructuredAstValue,
    body_statements: object,
    insertion_index: cython.longlong,
    assignment: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    delta: cython.longlong,
) -> DirectGlobalLoopInsertionStatus8616:
    """Insert the assignment at the proven in-body position."""
    dst_cvar = assignment.lhs
    if isinstance(body_statements, list):
        if _list_has_global_update_assignment_for_insn_8616(
            body_statements,
            project,
            dst_cvar,
            delta,
            ins_addr,
        ):
            root._inertia_global_update_assignment_already_present_8616 = True
            return DirectGlobalLoopInsertionStatus8616.NOT_APPLICABLE
        body_statements.insert(insertion_index, assignment)
    else:
        loop.body = structured_c.CStatements([assignment, body], codegen=assignment.codegen)
    return DirectGlobalLoopInsertionStatus8616.INSERTED
