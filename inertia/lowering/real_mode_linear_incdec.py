# cython: language_level=3, infer_types=True
"""Materialization of direct global and stack increment and decrement instructions.

Layer: Types/Lowering.
Responsibility: run the global and stack incdec materialization, relocate tagged loop moves and
materialize proven stack update loop iterators.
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
import sys
from collections.abc import Callable
from dataclasses import field

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_variable import SimMemoryVariable
from capstone.x86_const import (
    X86_INS_ADC,
    X86_INS_ADD,
    X86_INS_CALL,
    X86_INS_LCALL,
    X86_INS_MOV,
    X86_INS_POP,
    X86_INS_PUSH,
    X86_INS_SBB,
    X86_INS_SUB,
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_BP,
    X86_REG_INVALID,
    X86_REG_SP,
)

from inertia.ir.core import MemSpace
from inertia.lowering.structured_tags import copy_structured_tags_8616
from inertia.pipeline.structured_ast_query_index import StructuredAstQueryIndex8616

from .global_declarations import ctype_for_global_width_8616, record_global_declaration_spec_8616
from .real_mode_linear_branch_inserters import _function_backward_jump_edges_8616
from .real_mode_linear_call_frame_prunes import _instruction_addr_range_in_node_8616
from .real_mode_linear_contracts import (
    AngrProjectValue,
    DirectGlobalLoopInsertionStatus8616,
    DirectGlobalUpdateFact8616,
    DirectGlobalUpdateMaterializationKind8616,
    DirectStackLoopIteratorMaterialization8616,
    DirectStackUpdateFact8616,
    DirectStackUpdateOp8616,
    StructuredAstValue,
    _boundary_tuple_8616,
    _direct_global_update_name_8616,
    _record_direct_stack_update_lane_8616,
    log,
)
from .real_mode_linear_expressions import _iter_structured_c_nodes_8616, _type_for_access_width_8616
from .real_mode_linear_global_facts import (
    _capstone_insns_for_direct_global_update_8616,
    _direct_global_update_blocks_8616,
    _direct_global_update_instruction_facts_8616,
    _filter_direct_stack_update_facts_for_active_function_8616,
    _stack_mem_operand_offset_width_8616,
)
from .real_mode_linear_loop_inserters import (
    _edge_covers_ancestor_8616,
    _following_instruction_addr_in_node_8616,
    _GlobalLoopCollector8616,
    _insert_assignment_into_loop_body_8616,
    _insert_at_loop_body_start_after_condition_8616,
    _insert_before_nearest_following_tagged_statement_8616,
    _insert_global_update_before_nearest_following_tagged_statement_8616,
    _loop_body_insertion_candidates_8616,
    _loop_body_insertion_index_before_tagged_stack_move_8616,
    _node_reads_stack_cvar_8616,
)
from .real_mode_linear_low_half import _is_same_stack_update_assignment_8616
from .real_mode_linear_mov_evidence import (
    _callee_name_for_direct_stack_move_8616,
    _direct_call_target_from_operand_8616,
    _direct_global_mem_operand_offset_width_8616,
    _direct_stack_update_instruction_facts_8616,
    _is_stack_probe_helper_name_for_linear_lowering_8616,
)
from .real_mode_linear_mov_exprs import _direct_stack_update_source_expr_8616, _resolve_direct_stack_update_cvar_8616
from .real_mode_linear_stack_cvars import (
    _candidate_ins_addrs_8616,
    _direct_stack_update_assignment_8616,
    _is_same_global_update_assignment_8616,
    _list_has_global_update_assignment_for_insn_8616,
    _node_has_instruction_address_8616,
    _preferred_same_addr_global_name_8616,
    _rename_generated_same_addr_global_cvars_8616,
    _rendered_stack_update_assignment_ids_8616,
    _same_direct_stack_update_semantics_8616,
    _tree_has_covering_dword_update_assignment_for_insn_8616,
    _tree_has_global_update_assignment_for_insn_8616,
    _tree_has_untagged_global_update_assignment_8616,
)
from .real_mode_linear_statement_prunes import (
    _list_has_stack_move_assignment_8616,
    _removable_tagged_stack_move_assignment_count_8616,
    _remove_duplicate_stack_move_assignments_8616,
    _remove_tagged_stack_move_assignments_8616,
)
from .real_mode_linear_tagged_replacers import (
    _assignment_lhs_stack_offset_8616,
    _expr_reads_stack_offset_8616,
    _has_existing_stack_update_assignment_8616,
    _remove_conflicting_tagged_stack_update_assignments_8616,
    _replace_stack_update_loop_iterator_8616,
    _replace_tagged_assignment_8616,
    _replace_unique_tagged_dirty_stack_update_8616,
    _while_loop_update_candidates_8616,
)
from .storage_identity_facts import (
    GlobalStorageIdentityFact8616,
    StorageIdentityEvidenceKind8616,
    record_global_storage_identity_fact_8616,
)


def _candidate_function_ins_addrs_8616(
    project: AngrProjectValue,
    function: StructuredAstValue,
    ins_addr: cython.longlong,
) -> object:
    """Return address candidates proven to belong to the current function.

    Equality matching may consider translated and original address domains.
    Ordering must not compare an out-of-domain ``ins_addr +/- delta`` candidate
    with structured nodes from the current function.
    """
    decoded_addrs = frozenset(
        address
        for insn in builtins.iter(_direct_global_update_ordered_insns_8616(project, function))
        if isinstance(address := getattr(insn, "address", None), int)
    )
    return _candidate_ins_addrs_8616(project, ins_addr) & decoded_addrs


def _stack_update_falls_through_to_loop_guard_8616(
    project: AngrProjectValue,
    function: StructuredAstValue,
    fact: DirectStackUpdateFact8616,
    loop_guard_addr: cython.longlong,
) -> cython.bint:
    """Prove that a stack update falls through to a guard read of the same slot."""
    guard_addr: object
    guard_insn: object
    ins_addr: object
    update_addr: object
    update_insn: object
    update_size: object
    insn: object
    fact_addrs = frozenset(_candidate_ins_addrs_8616(project, fact.ins_addr))
    guard_addrs = frozenset(_candidate_ins_addrs_8616(project, loop_guard_addr))
    update_insn = None
    guard_insn = None
    for insn in _direct_global_update_ordered_insns_8616(project, function):
        # Capstone instructions are a third-party dynamic boundary.
        ins_addr = getattr(insn, "address", None)
        if not isinstance(ins_addr, int):
            continue
        if ins_addr in fact_addrs:
            update_insn = insn
        if ins_addr in guard_addrs:
            guard_insn = insn
    if update_insn is None or guard_insn is None:
        return False
    update_addr = getattr(update_insn, "address", None)
    update_size = getattr(update_insn, "size", None)
    guard_addr = getattr(guard_insn, "address", None)
    if (
        not isinstance(update_addr, int)
        or not isinstance(update_size, int)
        or update_size <= 0
        or not isinstance(guard_addr, int)
        or operator.ne(update_addr + update_size, guard_addr)
    ):
        return False
    operands = _boundary_tuple_8616(getattr(guard_insn, "operands", ()) or ())
    return any(
        operator.eq(_stack_mem_operand_offset_width_8616(operand), (fact.offset, fact.width))
        for operand in iter(operands)
    )


@cython.ccall
def _stack_update_fallthrough_guard_addr_8616(
    project: AngrProjectValue,
    function: StructuredAstValue,
    fact: DirectStackUpdateFact8616,
) -> int | None:
    """Return the exact adjacent guard address proven for one stack update."""
    update_addr: object
    update_size: object
    insn: object
    fact_addrs = _candidate_ins_addrs_8616(project, fact.ins_addr)
    for insn in _direct_global_update_ordered_insns_8616(project, function):
        # Capstone instructions are a third-party dynamic boundary.
        update_addr = getattr(insn, "address", None)
        update_size = getattr(insn, "size", None)
        if (
            not isinstance(update_addr, int)
            or update_addr not in fact_addrs
            or not isinstance(update_size, int)
            or update_size <= 0
        ):
            continue
        guard_addr = update_addr + update_size
        if _stack_update_falls_through_to_loop_guard_8616(
            project,
            function,
            fact,
            guard_addr,
        ):
            return guard_addr
    return None


@cython.ccall
def _replace_proven_while_stack_update_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    function: StructuredAstValue,
    fact: DirectStackUpdateFact8616,
    cvar: StructuredAstValue,
    replacement_factory: Callable[[StructuredAstValue], StructuredAstValue],
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> cython.bint:
    """Replace one dirty while latch anchored by an adjacent binary guard."""
    loop: object
    if query_index is not None:
        query_index.require_root(root)
    guard_addr = _stack_update_fallthrough_guard_addr_8616(
        project,
        function,
        fact,
    )
    if not isinstance(guard_addr, int):
        return False
    candidates: list[
        tuple[list[StructuredAstValue], cython.longlong, structured_c.CAssignment]
    ] = []
    nodes = query_index.nodes if query_index is not None else _iter_structured_c_nodes_8616(root)
    for loop in nodes:
        if isinstance(loop, structured_c.CWhileLoop):
            candidates.extend(
                _while_loop_update_candidates_8616(loop, project, guard_addr, cvar)
            )
    if len(candidates) != 1:
        return False
    owner, slot, statement = candidates[0]
    owner[slot] = replacement_factory(
        statement.tags or {"ins_addr": fact.ins_addr},
    )
    return True


@cython.ccall
def _materialize_proven_stack_update_loop_iterator_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    function: StructuredAstValue,
    fact: DirectStackUpdateFact8616,
    cvar: StructuredAstValue,
    source_expr: StructuredAstValue,
    replacement_factory: Callable[[StructuredAstValue], StructuredAstValue],
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> DirectStackLoopIteratorMaterialization8616:
    """Bind an adjacent binary latch update to exactly one structured ``for`` loop."""
    condition_range: object
    node: object
    if query_index is not None:
        query_index.require_root(root)
    guard_addr = _stack_update_fallthrough_guard_addr_8616(
        project,
        function,
        fact,
    )
    if not isinstance(guard_addr, int):
        return DirectStackLoopIteratorMaterialization8616(False, False)
    candidates: list[structured_c.CForLoop] = []
    nodes = query_index.nodes if query_index is not None else _iter_structured_c_nodes_8616(root)
    for node in nodes:
        if not isinstance(node, structured_c.CForLoop):
            continue
        if operator.ne(_assignment_lhs_stack_offset_8616(node.initializer), fact.offset):
            continue
        condition = node.condition
        condition_range = _instruction_addr_range_in_node_8616(
            condition,
            project,
            fact.ins_addr,
        )
        if (
            condition_range is None
            or not condition_range[0] <= guard_addr <= condition_range[1]
            or not _expr_reads_stack_offset_8616(condition, fact.offset)
        ):
            continue
        candidates.append(node)
    if len(candidates) != 1:
        return DirectStackLoopIteratorMaterialization8616(False, False)
    loop = candidates[0]
    iterator = loop.iterator
    if _is_same_stack_update_assignment_8616(
        iterator,
        cvar,
        fact.delta,
        source_expr,
        operation=fact.operation,
    ) and _node_has_instruction_address_8616(iterator, project, fact.ins_addr):
        return DirectStackLoopIteratorMaterialization8616(True, False)
    loop.iterator = replacement_factory({"ins_addr": fact.ins_addr})
    return DirectStackLoopIteratorMaterialization8616(True, True)


def _structured_loopback_edges_covering_instruction_8616(
    function: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    loop_range: object,
    condition_range: object,
) -> tuple[tuple[cython.longlong, cython.longlong], ...]:
    """Return binary backedges that contain the store and cover the structured loop."""
    if loop_range is None:
        return ()
    _loop_start, loop_end = loop_range
    repeated_region_start = (
        condition_range[0] if condition_range is not None else loop_range[0]
    )
    store_candidates = _candidate_function_ins_addrs_8616(
        project,
        function,
        ins_addr,
    )
    return tuple(
        (entry, jump)
        for entry, jump in builtins.iter(_function_backward_jump_edges_8616(function, project, ins_addr))
        if entry <= repeated_region_start
        and jump >= loop_end
        and any(entry <= candidate <= jump for candidate in iter(store_candidates))
    )


@cython.dataclasses.dataclass
class _TaggedLoopMoveRelocater8616:
    """Restore an exact tagged stack definition at its binary-proven loop scope."""

    project: StructuredAstValue
    function: StructuredAstValue
    ins_addr: StructuredAstValue
    dst_cvar: StructuredAstValue
    source_expr: StructuredAstValue
    assignment: StructuredAstValue
    backward_edges: StructuredAstValue
    seen: StructuredAstValue

    @cython.ccall
    def visit(self, node: object) -> cython.longlong:
        """Prefer the deepest loop with sufficient binary placement evidence."""
        statements: object
        if node is None or id(node) in self.seen:
            return 0
        self.seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            result = self._visit_statements_8616(statements)
            if result:
                return result
        return self._visit_control_links_8616(node)

    @cython.ccall
    def _visit_statements_8616(self, statements: object) -> cython.longlong:
        """Scan each statement; loop containers get the relocation arms."""
        index: object
        stmt: object
        for index, stmt in enumerate(tuple(statements)):
            if isinstance(
                stmt, (structured_c.CForLoop, structured_c.CWhileLoop, structured_c.CDoWhileLoop)
            ):
                result = self._visit_loop_statement_8616(statements, index, stmt)
                if result:
                    return result
                continue
            nested = self.visit(stmt)
            if nested:
                return nested
        return 0

    def _visit_loop_statement_8616(
        self,
        statements: object,
        index: cython.longlong,
        stmt: StructuredAstValue,
    ) -> cython.longlong:
        """Try the in-loop and before-loop relocation arms for one loop."""
        condition_range: object
        loop_range: object
        nested = self.visit(getattr(stmt, "body", None))
        if nested:
            return nested
        if isinstance(stmt, structured_c.CDoWhileLoop):
            # Post-test conditions execute after the body. Keep exact
            # body stores in place so loop-carried state is preserved.
            return 0
        tagged_count = _removable_tagged_stack_move_assignment_count_8616(
            stmt,
            self.project,
            self.ins_addr,
            self.dst_cvar,
            self.source_expr,
        )
        if tagged_count == 0:
            return 0
        condition_range = _instruction_addr_range_in_node_8616(
            getattr(stmt, "condition", None),
            self.project,
            self.ins_addr,
        )
        loop_range = _instruction_addr_range_in_node_8616(stmt, self.project, self.ins_addr)
        store_candidates = _candidate_function_ins_addrs_8616(
            self.project,
            self.function,
            self.ins_addr,
        )
        covering_loopback_edges = _structured_loopback_edges_covering_instruction_8616(
            self.function,
            self.project,
            self.ins_addr,
            loop_range,
            condition_range,
        )
        following_loop_addr = _following_instruction_addr_in_node_8616(
            stmt,
            self.project,
            self.ins_addr,
            set(),
        )
        in_loop_insertion_index = (
            _loop_body_insertion_index_before_tagged_stack_move_8616(
                stmt,
                self.project,
                self.ins_addr,
                self.dst_cvar,
                self.source_expr,
            )
        )
        machine_loop_after_store = bool(
            loop_range is not None
            and any(
                any(candidate < entry for candidate in iter(store_candidates))
                and (
                    entry <= loop_range[0]
                    or (
                        condition_range is None
                        and isinstance(following_loop_addr, int)
                        and entry <= following_loop_addr
                    )
                )
                and jump >= loop_range[1]
                for entry, jump in iter(self.backward_edges)
            )
        )
        self._debug_loop_relocate_8616(
            stmt,
            tagged_count,
            condition_range,
            loop_range,
            machine_loop_after_store,
            covering_loopback_edges,
            in_loop_insertion_index,
        )
        result = self._try_in_loop_relocate_8616(
            stmt,
            tagged_count,
            covering_loopback_edges,
            in_loop_insertion_index,
        )
        if result:
            return result
        return self._try_before_loop_relocate_8616(
            statements,
            index,
            stmt,
            tagged_count,
            condition_range,
            store_candidates,
            machine_loop_after_store,
        )

    @cython.ccall
    def _debug_loop_relocate_8616(
        self,
        stmt: StructuredAstValue,
        tagged_count: cython.longlong,
        condition_range: object,
        loop_range: object,
        machine_loop_after_store: cython.bint,
        covering_loopback_edges: StructuredAstValue,
        in_loop_insertion_index: object,
    ) -> None:
        """Emit optional debug noise for the loop relocation decision."""
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                "[direct-stack-move-before-loop] ins=%#x tagged=%d condition=%r loop=%r "
                "machine_after=%s covering=%r read_before_tagged=%s reads_dst=%s",
                self.ins_addr,
                tagged_count,
                condition_range,
                loop_range,
                machine_loop_after_store,
                covering_loopback_edges,
                in_loop_insertion_index is not None,
                _node_reads_stack_cvar_8616(stmt, self.dst_cvar),
            )

    @cython.ccall
    def _try_in_loop_relocate_8616(
        self,
        stmt: StructuredAstValue,
        tagged_count: cython.longlong,
        covering_loopback_edges: StructuredAstValue,
        in_loop_insertion_index: object,
    ) -> cython.longlong:
        """Insert inside the loop when a covering loopback edge proves it."""
        loop_body_statements: object
        if not (
            tagged_count > 0 and covering_loopback_edges and in_loop_insertion_index is not None
        ):
            return 0
        loop_body_statements = getattr(
            getattr(stmt, "body", None),
            "statements",
            None,
        )
        if not isinstance(loop_body_statements, list):
            return 0
        loop_body_statements.insert(in_loop_insertion_index, self.assignment)
        removed = _remove_duplicate_stack_move_assignments_8616(
            stmt,
            self.project,
            self.ins_addr,
            self.dst_cvar,
            self.source_expr,
            self.assignment,
        )
        if removed != tagged_count:
            raise AssertionError("tagged stack-move count changed during in-loop relocation")
        return removed

    def _try_before_loop_relocate_8616(
        self,
        statements: object,
        index: cython.longlong,
        stmt: StructuredAstValue,
        tagged_count: cython.longlong,
        condition_range: object,
        store_candidates: StructuredAstValue,
        machine_loop_after_store: cython.bint,
    ) -> cython.longlong:
        """Relocate the tagged copy just before the loop when proven safe."""
        condition_store_before = condition_range is not None and any(
            candidate < condition_range[0] for candidate in iter(store_candidates)
        )
        if not (
            tagged_count > 0
            and (condition_store_before or machine_loop_after_store)
            and _node_reads_stack_cvar_8616(stmt, self.dst_cvar)
        ):
            return 0
        removed = _remove_tagged_stack_move_assignments_8616(
            stmt,
            self.project,
            self.ins_addr,
            self.dst_cvar,
            self.source_expr,
        )
        if removed != tagged_count:
            raise AssertionError("tagged stack-move count changed during relocation")
        if _list_has_stack_move_assignment_8616(
            statements[:index],
            self.dst_cvar,
            self.source_expr,
        ):
            return removed
        insertion_index = self._relocated_insertion_index_8616(statements, index)
        statements.insert(insertion_index, self.assignment)
        return removed

    @cython.ccall
    def _relocated_insertion_index_8616(
        self, statements: object, index: cython.longlong
    ) -> cython.longlong:
        """Walk back over previously relocated stores of a later origin."""
        previous_origin: object
        previous_tags: object
        insertion_index = index
        while insertion_index > 0:
            previous_tags = copy_structured_tags_8616(
                getattr(statements[insertion_index - 1], "tags", None)
            )
            if previous_tags is None:
                break
            previous_origin = previous_tags.get("inertia_relocated_from_ins_addr")
            if not isinstance(previous_origin, int):
                break
            if previous_origin <= self.ins_addr:
                break
            insertion_index -= 1
        return insertion_index

    @cython.ccall
    def _visit_control_links_8616(self, node: StructuredAstValue) -> cython.longlong:
        """Recurse into bodies, else branches, and condition/body pairs."""
        pairs: object
        _condition: object
        attr: object
        body: object
        for attr in ("body", "else_node"):
            nested = self.visit(getattr(node, attr, None))
            if nested:
                return nested
        pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                nested = self.visit(body)
                if nested:
                    return nested
        return 0


@cython.ccall
def _relocate_tagged_stack_move_before_proven_loop_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    function: StructuredAstValue,
    ins_addr: cython.longlong,
    dst_cvar: StructuredAstValue,
    source_expr: StructuredAstValue,
    assignment: StructuredAstValue,
) -> cython.longlong:
    """Restore an exact tagged stack definition at its binary-proven loop scope."""
    relocater = _TaggedLoopMoveRelocater8616(
        project=project,
        function=function,
        ins_addr=ins_addr,
        dst_cvar=dst_cvar,
        source_expr=source_expr,
        assignment=assignment,
        backward_edges=_function_backward_jump_edges_8616(function, project, ins_addr),
        seen=set(),
    )
    return relocater.visit(root)


def _insert_global_update_in_proven_loop_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    function: StructuredAstValue,
    ins_addr: cython.longlong,
    assignment: StructuredAstValue,
    *,
    delta: cython.longlong,
) -> DirectGlobalLoopInsertionStatus8616:
    """Insert a repeated global effect only in its deepest binary-proven loop."""
    loop_types = (structured_c.CForLoop, structured_c.CWhileLoop, structured_c.CDoWhileLoop)
    fact_candidates = _candidate_function_ins_addrs_8616(
        project,
        function,
        ins_addr,
    )
    loops: list[
        tuple[
            cython.longlong,
            StructuredAstValue,
            tuple[cython.longlong, cython.longlong],
            tuple[int, int] | None,
            tuple[tuple[tuple[cython.longlong, cython.longlong], tuple[int, int] | None], ...],
        ]
    ] = []
    seen: set[cython.longlong] = set()
    collector = _GlobalLoopCollector8616(
        project=project,
        ins_addr=ins_addr,
        fact_candidates=fact_candidates,
        loops=loops,
        seen=seen,
        loop_types=loop_types,
    )
    collector.collect(root, 0, ())
    if not loops:
        return DirectGlobalLoopInsertionStatus8616.NOT_APPLICABLE

    _depth, loop, loop_range, condition_range, ancestors = max(loops, key=lambda item: item[0])
    covering_edges = _structured_loopback_edges_covering_instruction_8616(
        function,
        project,
        ins_addr,
        loop_range,
        condition_range,
    )
    local_edges = tuple(
        edge
        for edge in iter(covering_edges)
        if not any(_edge_covers_ancestor_8616(edge, ancestor) for ancestor in iter(ancestors))
    )
    if not local_edges:
        return DirectGlobalLoopInsertionStatus8616.REFUSED_UNPROVEN_NESTED_SCOPE

    body = loop.body
    body_statements = body.statements if isinstance(body, structured_c.CStatements) else None
    insertion_candidates = _loop_body_insertion_candidates_8616(
        body,
        body_statements,
        project,
        ins_addr,
        local_edges,
    )
    insertion_candidates = [candidate for candidate in iter(insertion_candidates) if candidate[0] > 0]
    if not insertion_candidates:
        return DirectGlobalLoopInsertionStatus8616.REFUSED_UNPROVEN_NESTED_SCOPE

    _distance, insertion_index = min(insertion_candidates)
    return _insert_assignment_into_loop_body_8616(
        root,
        loop,
        body,
        body_statements,
        insertion_index,
        assignment,
        project,
        ins_addr,
        delta,
    )


def _direct_global_update_ordered_insns_8616(
    project: AngrProjectValue, function: StructuredAstValue
) -> object:
    """Return one deterministic instruction per address from dynamic angr blocks.

    ``_direct_global_update_blocks_8616`` may combine CFG blocks with a linear
    decode of the same function.  Consumers reason about adjacent machine
    instructions, so duplicate addresses must be collapsed before ordering.
    """
    address: object
    insn: object
    block: object
    wrapper: object
    by_address: dict[cython.longlong, StructuredAstValue] = {}
    for block in _direct_global_update_blocks_8616(project, function):
        for wrapper in _capstone_insns_for_direct_global_update_8616(project, block):
            insn = getattr(wrapper, "insn", wrapper)
            address = getattr(insn, "address", None)
            if isinstance(address, int):
                by_address.setdefault(address, insn)
    return _boundary_tuple_8616(by_address[address] for address in builtins.iter(sorted(by_address)))


@cython.ccall
def _direct_global_update_has_adjacent_high_carry_8616(
    project: AngrProjectValue,
    function: StructuredAstValue,
    fact: DirectGlobalUpdateFact8616,
) -> cython.bint:
    """Prove that a low-word update continues into its adjacent high word."""
    expected_high_id: object
    low_id: object
    low_size: object
    index: object
    low_insn: object
    insns = _direct_global_update_ordered_insns_8616(project, function)
    for index, low_insn in enumerate(insns[:-1]):
        if operator.ne(getattr(low_insn, "address", None), fact.ins_addr):
            continue
        low_id = getattr(low_insn, "id", None)
        if not isinstance(low_id, int):
            return False
        expected_high_id = {
            X86_INS_ADD: X86_INS_ADC,
            X86_INS_SUB: X86_INS_SBB,
        }.get(low_id)
        if expected_high_id is None:
            return False
        high_insn = insns[index + 1]
        low_size = getattr(low_insn, "size", None)
        if (
            not isinstance(low_size, int)
            or low_size <= 0
            or operator.ne(getattr(high_insn, "address", None), fact.ins_addr + low_size)
            or operator.ne(getattr(high_insn, "id", None), expected_high_id)
        ):
            return False
        high_operands = _boundary_tuple_8616(
            getattr(high_insn, "operands", ()) or ()
        )
        if len(high_operands) != 2:
            return False
        high_slot = _direct_global_mem_operand_offset_width_8616(
            high_operands[0]
        )
        return (
            high_slot == (((fact.displacement & 0xFFFF) + 2) & 0xFFFF, 2)
            and operator.eq(getattr(high_operands[1], "type", None), X86_OP_IMM)
            and int(getattr(high_operands[1], "imm", 1) or 0) == 0
        )
    return False


@cython.ccall
def _operand_is_stack_memory_8616(operand: StructuredAstValue) -> cython.bint:
    base: object
    index: object
    mem: object
    if operator.ne(getattr(operand, "type", None), X86_OP_MEM):
        return False
    mem = getattr(operand, "mem", None)
    if mem is None:
        return False
    base = getattr(mem, "base", X86_REG_INVALID)
    index = getattr(mem, "index", X86_REG_INVALID)
    return base in {X86_REG_BP, X86_REG_SP} and index in {0, X86_REG_INVALID}


def _setup_prefix_instruction_is_nonsemantic_8616(project: AngrProjectValue, insn: StructuredAstValue) -> cython.bint:
    insn_id: object
    target: object
    insn_id = getattr(insn, "id", None)
    operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
    if insn_id in {X86_INS_PUSH, X86_INS_POP}:
        return all(getattr(operand, "type", None) in {X86_OP_REG, X86_OP_IMM} for operand in iter(operands))
    if operator.eq(insn_id, X86_INS_MOV):
        return all(
            operator.ne(getattr(operand, "type", None), X86_OP_MEM) or _operand_is_stack_memory_8616(operand)
            for operand in iter(operands)
        )
    if insn_id in {X86_INS_ADD, X86_INS_SUB}:
        if len(operands) != 2 or operator.ne(getattr(operands[0], "type", None), X86_OP_REG):
            return False
        return getattr(operands[0], "reg", None) in {X86_REG_SP, X86_REG_BP}
    if insn_id in {X86_INS_CALL, X86_INS_LCALL}:
        if len(operands) != 1:
            return False
        target = _direct_call_target_from_operand_8616(operands[0])
        if target is None:
            return False
        callee_name, _callee, _resolved_target = _callee_name_for_direct_stack_move_8616(project, target)
        return _is_stack_probe_helper_name_for_linear_lowering_8616(callee_name)
    return False


@cython.ccall
def _direct_global_update_can_insert_at_body_start_8616(
    project: AngrProjectValue, function: StructuredAstValue, fact: DirectGlobalUpdateFact8616
) -> cython.bint:
    ins_addr: object
    insn: object
    insns = _direct_global_update_ordered_insns_8616(project, function)
    if not insns:
        return False
    found_fact = False
    for insn in insns:
        ins_addr = getattr(insn, "address", None)
        if not isinstance(ins_addr, int):
            continue
        if operator.eq(ins_addr, fact.ins_addr):
            found_fact = True
            break
        if ins_addr > fact.ins_addr:
            break
        if not _setup_prefix_instruction_is_nonsemantic_8616(project, insn):
            return False
    return found_fact


@cython.ccall
def _insert_global_update_at_body_start_8616(
    root: StructuredAstValue, project: AngrProjectValue, assignment: StructuredAstValue, *, delta: cython.longlong, ins_addr: cython.longlong
) -> cython.bint:
    dst_cvar: object
    statements: object
    statements = getattr(root, "statements", None)
    if not isinstance(statements, list):
        return False
    dst_cvar = getattr(assignment, "lhs", None)
    if _list_has_global_update_assignment_for_insn_8616(statements, project, dst_cvar, delta, ins_addr):
        root._inertia_global_update_assignment_already_present_8616 = True
        return False
    if _tree_has_untagged_global_update_assignment_8616(root, dst_cvar, delta):
        root._inertia_global_update_assignment_already_present_8616 = True
        return False
    statements.insert(0, assignment)
    return True


def _debug_global_update_insn_dump_8616(
    codegen: StructuredAstValue,
    project: StructuredAstValue,
    function: StructuredAstValue,
    facts: StructuredAstValue,
) -> None:
    """Emit the optional INERTIA_DEBUG_GLOBAL_UPDATE instruction summary."""
    insn: object
    block: object
    wrapper: object
    blocks = _direct_global_update_blocks_8616(project, function)
    insn_debug = []
    for block in blocks:
        for wrapper in _capstone_insns_for_direct_global_update_8616(project, block)[:8]:
            insn = getattr(wrapper, "insn", wrapper)
            insn_debug.append(
                (
                    getattr(insn, "address", None),
                    getattr(insn, "id", None),
                    getattr(insn, "mnemonic", None),
                    len(_boundary_tuple_8616(getattr(insn, "operands", ()) or ())),
                )
            )
    print(
        "[dbg-global-update] "
        f"func={getattr(function, 'addr', None)!r} "
        f"cfunc={getattr(getattr(codegen, 'cfunc', None), 'addr', None)!r} "
        f"blocks={_boundary_tuple_8616(getattr(block, 'addr', None) for block in iter(blocks))!r} "
        f"insns={tuple(insn_debug)!r} "
        f"facts={facts!r}",
        file=sys.stderr,
        flush=True,
    )


@cython.ccall
def _republish_codegen_root_8616(codegen: StructuredAstValue, root: StructuredAstValue) -> None:
    """Publish the rewritten root on every cfunc projection."""
    with contextlib.suppress(Exception):
        codegen.cfunc.body = root
    with contextlib.suppress(Exception):
        codegen.cfunc.statements = root
    with contextlib.suppress(Exception):
        codegen.cfunc.stmt = root
    with contextlib.suppress(Exception):
        codegen.cfunc.statements = root
    with contextlib.suppress(Exception):
        codegen.cfunc.stmt = root


@cython.dataclasses.dataclass
class _GlobalIncdecRun8616:
    """Materialize direct no-base/no-index real-mode global INC/DEC effects."""

    codegen: StructuredAstValue
    project: StructuredAstValue
    function: StructuredAstValue
    root: StructuredAstValue
    stats: object
    changed: cython.bint = False
    addr: cython.longlong = 0
    width: cython.longlong = 0
    delta: cython.longlong = 0
    name: str = ""
    cvar: StructuredAstValue = None

    @cython.ccall
    def _record_storage_identity_8616(self, ins_addr: cython.longlong) -> None:
        """Retain the exact DS object after new or prior materialization."""
        record_global_storage_identity_fact_8616(
            self.codegen,
            GlobalStorageIdentityFact8616(
                space=MemSpace.DS,
                offset=self.addr,
                width=self.width,
                name=self.name,
                evidence_addr=ins_addr,
                kind=StorageIdentityEvidenceKind8616.DIRECT_GLOBAL_UPDATE,
            ),
        )

    @cython.ccall
    def _build_fact_cvar_8616(self, fact: DirectGlobalUpdateFact8616) -> StructuredAstValue:
        """Name the global, rename generated cvars, and build the carrier cvar."""
        unified: object
        variables_in_use: object
        self.addr = fact.displacement & 0xFFFF
        self.width = fact.width if fact.width in {1, 2} else 2
        self.delta = fact.delta
        self.stats["classified_fact_count"] = int(self.stats.get("classified_fact_count", 0) or 0) + 1
        name = _direct_global_update_name_8616(
            self.project, getattr(getattr(self.codegen, "cfunc", None), "addr", None), self.addr
        )
        self.name = _preferred_same_addr_global_name_8616(self.root, self.addr, self.width, name)
        renamed_count = _rename_generated_same_addr_global_cvars_8616(self.root, self.addr, self.width, self.name)
        if renamed_count:
            self.changed = True
        variable = SimMemoryVariable(
            self.addr, self.width, name=self.name, region=getattr(getattr(self.codegen, "cfunc", None), "addr", None)
        )
        cvar = structured_c.CVariable(
            variable,
            unified_variable=variable,
            variable_type=_type_for_access_width_8616(self.width),
            codegen=self.codegen,
            tags={"ins_addr": fact.ins_addr},
        )
        variables_in_use = getattr(self.codegen.cfunc, "variables_in_use", None)
        if isinstance(variables_in_use, dict):
            variables_in_use[variable] = cvar
        unified = getattr(self.codegen.cfunc, "unified_local_vars", None)
        if isinstance(unified, dict):
            unified[variable] = {(cvar, getattr(cvar, "variable_type", None))}
        return cvar

    @cython.ccall
    def _replacement_factory_8616(self, tags: StructuredAstValue) -> StructuredAstValue:
        """Build the update assignment for a tagged node."""
        rhs = structured_c.CBinaryOp(
            "Add" if self.delta > 0 else "Sub",
            self.cvar,
            structured_c.CConstant(abs(int(self.delta)), _type_for_access_width_8616(self.width), codegen=self.codegen),
            codegen=self.codegen,
        )
        return structured_c.CAssignment(self.cvar, rhs, codegen=self.codegen, tags=tags)

    @cython.ccall
    def _count_already_materialized_8616(self) -> None:
        """Count one already-materialized consumed fact."""
        self.stats["already_materialized_count"] = int(
            self.stats.get("already_materialized_count", 0) or 0
        ) + 1
        self.stats["consumed_fact_count"] = int(
            self.stats.get("consumed_fact_count", 0) or 0
        ) + 1

    @cython.ccall
    def _already_materialized_8616(
        self,
        fact: DirectGlobalUpdateFact8616,
        fact_key: DirectGlobalUpdateFact8616,
        consumed_facts: object,
    ) -> cython.bint:
        """Handle facts whose update already exists in the structured tree."""
        if (
            _direct_global_update_has_adjacent_high_carry_8616(
                self.project,
                self.function,
                fact,
            )
            and _tree_has_covering_dword_update_assignment_for_insn_8616(
                self.root,
                self.project,
                addr=self.addr,
                delta=self.delta,
                ins_addr=fact.ins_addr,
            )
        ):
            consumed_facts.add(fact_key)
            self._record_storage_identity_8616(fact.ins_addr)
            self._count_already_materialized_8616()
            return True
        if fact_key in consumed_facts and _tree_has_global_update_assignment_for_insn_8616(
            self.root, self.project, self.cvar, self.delta, fact.ins_addr
        ):
            self._record_storage_identity_8616(fact.ins_addr)
            self._count_already_materialized_8616()
            if os.environ.get("INERTIA_DEBUG_GLOBAL_UPDATE") == "1":
                print(
                    f"[dbg-global-update] consumed-fact-present ins={fact.ins_addr:#x} addr={self.addr:#x} name={self.name}",
                    file=sys.stderr,
                    flush=True,
                )
            return True
        if _tree_has_global_update_assignment_for_insn_8616(self.root, self.project, self.cvar, self.delta, fact.ins_addr):
            consumed_facts.add(fact_key)
            self._record_storage_identity_8616(fact.ins_addr)
            self._count_already_materialized_8616()
            if os.environ.get("INERTIA_DEBUG_GLOBAL_UPDATE") == "1":
                print(
                    f"[dbg-global-update] already-in-tree ins={fact.ins_addr:#x} addr={self.addr:#x} name={self.name}",
                    file=sys.stderr,
                    flush=True,
                )
            return True
        return False

    @cython.ccall
    def _insert_fallback_8616(
        self, fact: DirectGlobalUpdateFact8616, inserted_assignment: StructuredAstValue
    ) -> tuple[cython.bint, StructuredAstValue]:
        """Try loop, tagged-statement, and body-start insertion in order."""
        loop_status = _insert_global_update_in_proven_loop_8616(
            self.root,
            self.project,
            self.function,
            fact.ins_addr,
            inserted_assignment,
            delta=self.delta,
        )
        if loop_status is DirectGlobalLoopInsertionStatus8616.INSERTED:
            self.stats["loop_inserted_count"] = int(self.stats.get("loop_inserted_count", 0) or 0) + 1
            return True, DirectGlobalUpdateMaterializationKind8616.INSERTED_IN_PROVEN_LOOP
        materialized_by = None
        materialized = False
        if loop_status is DirectGlobalLoopInsertionStatus8616.NOT_APPLICABLE:
            materialized = _insert_global_update_before_nearest_following_tagged_statement_8616(
                self.root,
                self.project,
                fact.ins_addr,
                inserted_assignment,
                delta=self.delta,
            )
        if materialized:
            materialized_by = DirectGlobalUpdateMaterializationKind8616.INSERTED_BEFORE_NEXT_TAGGED_STATEMENT
            self.stats["inserted_count"] = int(self.stats.get("inserted_count", 0) or 0) + 1
        elif (
            loop_status is DirectGlobalLoopInsertionStatus8616.NOT_APPLICABLE
            and _direct_global_update_can_insert_at_body_start_8616(self.project, self.function, fact)
        ):
            materialized = _insert_global_update_at_body_start_8616(
                self.root,
                self.project,
                inserted_assignment,
                delta=self.delta,
                ins_addr=fact.ins_addr,
            )
            if materialized:
                materialized_by = DirectGlobalUpdateMaterializationKind8616.INSERTED_AT_BODY_START
                self.stats["body_start_inserted_count"] = int(self.stats.get("body_start_inserted_count", 0) or 0) + 1
        return materialized, materialized_by

    @cython.ccall
    def _fail_materialization_8616(self, fact: DirectGlobalUpdateFact8616) -> None:
        """Count the failure or mark the update as already present."""
        if bool(getattr(self.root, "_inertia_global_update_assignment_already_present_8616", False)):
            self._record_storage_identity_8616(fact.ins_addr)
            self.stats["already_materialized_count"] = int(self.stats.get("already_materialized_count", 0) or 0) + 1
            if os.environ.get("INERTIA_DEBUG_GLOBAL_UPDATE") == "1":
                print(
                    f"[dbg-global-update] already-present ins={fact.ins_addr:#x} addr={self.addr:#x} name={self.name}",
                    file=sys.stderr,
                    flush=True,
                )
            return
        self.stats["failure_count"] = int(self.stats.get("failure_count", 0) or 0) + 1
        if os.environ.get("INERTIA_DEBUG_GLOBAL_UPDATE") == "1":
            print(
                "[dbg-global-update] failed-materialize "
                f"ins={fact.ins_addr:#x} addr={self.addr:#x} name={self.name} stats={self.stats!r}",
                file=sys.stderr,
                flush=True,
            )

    @cython.ccall
    def _publish_materialized_8616(
        self, fact: DirectGlobalUpdateFact8616, materialized_by: object
    ) -> None:
        """Record declarations, evidence, and identity for a materialized fact."""
        record_global_declaration_spec_8616(
            self.codegen,
            ctype=ctype_for_global_width_8616(self.width),
            name=self.name,
            array_len=None,
        )
        evidence = _boundary_tuple_8616(getattr(self.codegen, "_inertia_direct_global_update_evidence_8616", ()) or ())
        self.codegen._inertia_direct_global_update_evidence_8616 = tuple(
            dict.fromkeys(
                tuple(evidence) + ((("displacement", self.addr), ("width", self.width), ("delta", self.delta), ("ins_addr", fact.ins_addr), ("name", self.name)),)
            )
        )
        self._record_storage_identity_8616(fact.ins_addr)
        self.stats["materialized_count"] = int(self.stats.get("materialized_count", 0) or 0) + 1
        if os.environ.get("INERTIA_DEBUG_GLOBAL_UPDATE") == "1":
            print(
                "[dbg-global-update] materialized "
                f"kind={materialized_by.name if materialized_by is not None else None} "
                f"ins={fact.ins_addr:#x} addr={self.addr:#x} name={self.name} stats={self.stats!r}",
                file=sys.stderr,
                flush=True,
            )

    def _materialize_fact_8616(
        self,
        fact: DirectGlobalUpdateFact8616,
        consumed_facts: object,
    ) -> None:
        """Materialize one INC/DEC fact through replace-then-insert ordering."""
        materialized_by: object
        self.cvar = self._build_fact_cvar_8616(fact)
        fact_key = DirectGlobalUpdateFact8616(self.addr, self.width, int(self.delta), int(fact.ins_addr))
        if self._already_materialized_8616(fact, fact_key, consumed_facts):
            return
        self.root._inertia_global_update_assignment_already_present_8616 = False
        materialized = _replace_tagged_assignment_8616(
            self.root,
            self.project,
            fact.ins_addr,
            self._replacement_factory_8616,
            remove_duplicate_tagged_assignments=True,
            already_materialized_predicate=lambda node: (
                _is_same_global_update_assignment_8616(node, self.cvar, self.delta)
            ),
            already_materialized_attr="_inertia_global_update_assignment_already_present_8616",
        )
        materialized_by = (
            DirectGlobalUpdateMaterializationKind8616.REPLACED_TAGGED_ASSIGNMENT if materialized else None
        )
        if materialized:
            self.stats["replaced_count"] = int(self.stats.get("replaced_count", 0) or 0) + 1
        else:
            inserted_assignment = self._replacement_factory_8616({"ins_addr": fact.ins_addr})
            materialized, kind = self._insert_fallback_8616(fact, inserted_assignment)
            if materialized_by is None:
                materialized_by = kind
        if not materialized:
            self._fail_materialization_8616(fact)
            return
        consumed_facts.add(fact_key)
        self._publish_materialized_8616(fact, materialized_by)
        self.changed = True


@cython.ccall
def _resolve_update_function_8616(
    codegen: StructuredAstValue, project: StructuredAstValue, function: object
) -> StructuredAstValue:
    """Resolve the angr function for the active cfunc when not supplied."""
    func_addr: object
    if function is None:
        func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
        with contextlib.suppress(Exception):
            function = project.kb.functions.function(addr=func_addr, create=False)
    return function


@cython.ccall
def _global_update_stats_8616(codegen: StructuredAstValue) -> object:
    """Return the codegen-owned global-update stats bucket, creating it once."""
    stats: object
    stats = getattr(codegen, "_inertia_direct_global_update_lowering_8616", None)
    if not isinstance(stats, dict):
        stats = {
            "raw_fact_count": 0,
            "classified_fact_count": 0,
            "materialized_count": 0,
            "replaced_count": 0,
            "loop_inserted_count": 0,
            "inserted_count": 0,
            "body_start_inserted_count": 0,
            "already_materialized_count": 0,
            "consumed_fact_count": 0,
            "failure_count": 0,
        }
        codegen._inertia_direct_global_update_lowering_8616 = stats
    return stats


@cython.ccall
def _consumed_global_update_facts_8616(codegen: StructuredAstValue) -> object:
    """Return the codegen-owned consumed-fact set, creating it once."""
    consumed_facts: object
    consumed_facts = getattr(codegen, "_inertia_consumed_direct_global_update_facts_8616", None)
    if not isinstance(consumed_facts, set):
        consumed_facts = set()
        codegen._inertia_consumed_direct_global_update_facts_8616 = consumed_facts
    return consumed_facts


@cython.ccall
def materialize_direct_global_incdec_instructions_8616(
    codegen: StructuredAstValue, project: StructuredAstValue | None = None, function: StructuredAstValue | None = None
) -> cython.bint:
    """Materialize direct no-base/no-index real-mode global INC/DEC effects."""
    root: object
    fact: object
    if project is None:
        project = getattr(codegen, "project", None)
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if project is None or root is None:
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                "[direct-stack-mov] unavailable project=%s root=%s",
                project is not None,
                root is not None,
            )
        return False
    function = _resolve_update_function_8616(codegen, project, function)
    if function is None:
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                "[direct-stack-mov] function unavailable cfunc_addr=%r",
                getattr(getattr(codegen, "cfunc", None), "addr", None),
            )
        return False

    stats = _global_update_stats_8616(codegen)
    facts = _direct_global_update_instruction_facts_8616(project, function)
    if os.environ.get("INERTIA_DEBUG_GLOBAL_UPDATE") == "1":
        _debug_global_update_insn_dump_8616(codegen, project, function, facts)
    stats["raw_fact_count"] = int(stats.get("raw_fact_count", 0) or 0) + len(facts)
    if not facts:
        return False

    run = _GlobalIncdecRun8616(
        codegen=codegen,
        project=project,
        function=function,
        root=root,
        stats=stats,
    )
    consumed_facts = _consumed_global_update_facts_8616(codegen)
    for fact in facts:
        run._materialize_fact_8616(fact, consumed_facts)

    if run.changed:
        _republish_codegen_root_8616(codegen, root)
    return run.changed


@cython.ccall
def _stack_update_stats_8616(codegen: StructuredAstValue) -> object:
    """Return the codegen-owned stack-update stats bucket, creating it once."""
    stats: object
    stats = getattr(codegen, "_inertia_direct_stack_update_lowering_8616", None)
    if not isinstance(stats, dict):
        stats = {
            "raw_fact_count": 0,
            "classified_fact_count": 0,
            "materialized_count": 0,
            "failure_count": 0,
            "refused_count": 0,
            "conflicting_tagged_assignment_removed_count": 0,
        }
        codegen._inertia_direct_stack_update_lowering_8616 = stats
    return stats


@cython.dataclasses.dataclass
class _StackIncdecRun8616:
    """Materialize direct BP-relative stack INC/DEC effects at their tagged C node."""

    codegen: StructuredAstValue
    project: StructuredAstValue
    function: StructuredAstValue
    root: StructuredAstValue
    stats: object
    debug_stack_noise: cython.bint
    changed: cython.bint = False
    query_index: StructuredAstValue = None
    fact: StructuredAstValue = None
    width: cython.longlong = 2
    cvar: StructuredAstValue = None
    source_expr: StructuredAstValue = None
    rendered_assignment_ids: object = None

    @cython.ccall
    def _replacement_factory_8616(self, tags: StructuredAstValue) -> StructuredAstValue:
        """Build the stack-update assignment for a tagged node."""
        return _direct_stack_update_assignment_8616(
            self.codegen,
            self.cvar,
            self.width,
            self.fact.delta,
            tags=tags,
            source_expr=self.source_expr,
            operation=self.fact.operation,
        )

    @cython.ccall
    def _has_rendered_owner_8616(self, node: StructuredAstValue) -> cython.bint:
        """Use one ownership index for this mutable replacement attempt."""
        if self.rendered_assignment_ids is None:
            self.rendered_assignment_ids = _rendered_stack_update_assignment_ids_8616(
                self.query_index.nodes
            )
        return id(node) in self.rendered_assignment_ids

    @cython.ccall
    def _already_materialized_predicate_8616(self, node: StructuredAstValue) -> cython.bint:
        return self._has_rendered_owner_8616(node) and _is_same_stack_update_assignment_8616(
            node, self.cvar, self.fact.delta, self.source_expr, operation=self.fact.operation
        )

    def _try_existing_assignment_8616(self, facts: StructuredAstValue) -> cython.bint:
        """Accept an existing equivalent update assignment with matching semantics."""
        semantic_fact_count = sum(
            1
            for candidate in iter(facts)
            if _same_direct_stack_update_semantics_8616(candidate, self.fact)
        )
        materialized = _has_existing_stack_update_assignment_8616(
            self.root,
            self.project,
            self.fact,
            self.cvar,
            self.source_expr,
            expected_semantic_count=semantic_fact_count,
            query_index=self.query_index,
        )
        if self.debug_stack_noise:
            log.warning(
                "[direct-stack-update-path] ins=%#x existing=%s semantic_count=%d",
                self.fact.ins_addr,
                materialized,
                semantic_fact_count,
            )
        return materialized

    @cython.ccall
    def _try_materialize_8616(self, facts: StructuredAstValue) -> tuple[cython.bint, cython.bint]:
        """Run the ordered materialization chain for one fact."""
        self.root._inertia_stack_update_assignment_already_present_8616 = False
        loop_iterator_result = _materialize_proven_stack_update_loop_iterator_8616(
            self.root,
            self.project,
            self.function,
            self.fact,
            self.cvar,
            self.source_expr,
            self._replacement_factory_8616,
            query_index=self.query_index,
        )
        materialized = loop_iterator_result.matched
        fact_changed = loop_iterator_result.changed
        if self.debug_stack_noise:
            log.warning(
                "[direct-stack-update-path] ins=%#x loop_iterator matched=%s changed=%s",
                self.fact.ins_addr,
                loop_iterator_result.matched,
                loop_iterator_result.changed,
            )
        if not materialized:
            materialized = _replace_proven_while_stack_update_8616(
                self.root,
                self.project,
                self.function,
                self.fact,
                self.cvar,
                self._replacement_factory_8616,
                query_index=self.query_index,
            )
            fact_changed = materialized
        if not materialized:
            materialized = self._try_existing_assignment_8616(facts)
        if materialized:
            fact_changed = self._remove_conflicting_8616() or fact_changed
        materialized, fact_changed = self._replacement_chain_8616(materialized, fact_changed)
        return materialized, fact_changed

    @cython.ccall
    def _remove_conflicting_8616(self) -> cython.bint:
        """Drop conflicting tagged duplicates after materialization."""
        removed_count = _remove_conflicting_tagged_stack_update_assignments_8616(
            self.root,
            self.project,
            self.fact,
            query_index=self.query_index,
        )
        self.stats["conflicting_tagged_assignment_removed_count"] = int(
            self.stats.get("conflicting_tagged_assignment_removed_count", 0) or 0
        ) + removed_count
        return removed_count > 0

    @cython.ccall
    def _replacement_chain_8616(self, materialized: cython.bint, fact_changed: cython.bint) -> object:
        """Continue the ordered replacement chain after loop/existing arms."""
        if not materialized and self.fact.operation is DirectStackUpdateOp8616.ARITHMETIC:
            materialized = _replace_stack_update_loop_iterator_8616(
                self.root,
                self.cvar,
                self.width,
                self.fact.delta,
                self._replacement_factory_8616,
                source_expr=self.source_expr,
                query_index=self.query_index,
            )
            fact_changed = materialized
        if not materialized and self.root._inertia_stack_update_assignment_already_present_8616:
            materialized = True
        if not materialized:
            materialized = _replace_tagged_assignment_8616(
                self.root,
                self.project,
                self.fact.ins_addr,
                self._replacement_factory_8616,
                allow_tagged_iterator_expression=True,
                remove_duplicate_tagged_assignments=True,
                already_materialized_predicate=self._already_materialized_predicate_8616,
                already_materialized_attr="_inertia_stack_update_assignment_already_present_8616",
                candidate_position_predicate=self._has_rendered_owner_8616,
            )
            fact_changed = materialized
        if not materialized:
            materialized = _replace_unique_tagged_dirty_stack_update_8616(
                self.root,
                self.project,
                self.fact,
                self.cvar,
                self._replacement_factory_8616,
                query_index=self.query_index,
            )
            fact_changed = materialized
        if not materialized and self.root._inertia_stack_update_assignment_already_present_8616:
            materialized = True
        return self._insert_chain_8616(materialized, fact_changed)

    @cython.ccall
    def _insert_chain_8616(self, materialized: cython.bint, fact_changed: cython.bint) -> tuple[cython.bint, cython.bint]:
        """Run the insertion arms for arithmetic facts that did not replace."""
        if not materialized and self.fact.operation is DirectStackUpdateOp8616.ARITHMETIC:
            inserted_assignment = self._replacement_factory_8616({"ins_addr": self.fact.ins_addr})
            materialized = _insert_at_loop_body_start_after_condition_8616(
                self.root,
                self.project,
                self.fact.ins_addr,
                inserted_assignment,
            )
            fact_changed = materialized
        if not materialized and self.fact.operation is DirectStackUpdateOp8616.ARITHMETIC:
            inserted_assignment = self._replacement_factory_8616({"ins_addr": self.fact.ins_addr})
            materialized = _insert_before_nearest_following_tagged_statement_8616(
                self.root,
                self.project,
                self.fact.ins_addr,
                inserted_assignment,
            )
            fact_changed = materialized
        elif not materialized:
            self.stats["refused_count"] = int(self.stats.get("refused_count", 0) or 0) + 1
        return materialized, fact_changed

    @cython.ccall
    def _record_materialized_8616(self) -> None:
        """Publish the materialization evidence entry for one fact."""
        self.stats["materialized_count"] = int(self.stats.get("materialized_count", 0) or 0) + 1
        evidence = _boundary_tuple_8616(getattr(self.codegen, "_inertia_direct_stack_update_evidence_8616", ()) or ())
        fact = self.fact
        self.codegen._inertia_direct_stack_update_evidence_8616 = _boundary_tuple_8616(
            dict.fromkeys(
                tuple(evidence) + ((("offset", fact.offset), ("width", self.width), ("delta", fact.delta), ("source_kind", fact.source_kind), ("source_value", fact.source_value), ("source_offset", fact.source_offset), ("source_base_offset", fact.source_base_offset), ("source_index_offset", fact.source_index_offset), ("source_index_scale", fact.source_index_scale), ("operation", fact.operation), ("ins_addr", fact.ins_addr), ("name", getattr(getattr(self.cvar, "variable", None), "name", None))),)
            )
        )

    @cython.ccall
    def materialize_fact_8616(self, fact: StructuredAstValue, facts: StructuredAstValue) -> None:
        """Materialize one stack-update fact, tracking per-fact change."""
        self.fact = fact
        self.rendered_assignment_ids = None
        if self.debug_stack_noise:
            log.warning(
                "[direct-stack-update] fact ins=%#x offset=%s delta=%s op=%s",
                fact.ins_addr,
                fact.offset,
                fact.delta,
                fact.operation.name,
            )
        self.width = fact.width if fact.width in {1, 2} else 2
        self.stats["classified_fact_count"] = int(self.stats.get("classified_fact_count", 0) or 0) + 1
        self.cvar = _resolve_direct_stack_update_cvar_8616(self.codegen, fact.offset, self.width)
        self.source_expr = _direct_stack_update_source_expr_8616(self.codegen, fact)
        if self.cvar is None or self.source_expr is None:
            self.stats["failure_count"] = int(self.stats.get("failure_count", 0) or 0) + 1
            return
        materialized, fact_changed = self._try_materialize_8616(facts)
        if not materialized:
            if self.root._inertia_stack_update_assignment_already_present_8616:
                return
            self.stats["failure_count"] = int(self.stats.get("failure_count", 0) or 0) + 1
            return
        self._record_materialized_8616()
        self.changed = fact_changed or self.changed
        if fact_changed:
            self.query_index = StructuredAstQueryIndex8616.build(self.root)


@cython.ccall
def _filtered_stack_update_facts_8616(
    codegen: StructuredAstValue,
    project: StructuredAstValue,
    function: StructuredAstValue,
    stats: object,
    debug_stack_noise: cython.bint,
    root: StructuredAstValue,
) -> StructuredAstValue:
    """Collect the stack-update facts filtered for the active function."""
    if debug_stack_noise:
        log.warning(
            "[direct-stack-update] start function=%#x root=%s",
            getattr(function, "addr", -1) or -1,
            type(root).__name__,
        )
    facts = _filter_direct_stack_update_facts_for_active_function_8616(
        project,
        function,
        _direct_stack_update_instruction_facts_8616(project, function),
    )
    stats["raw_fact_count"] = int(stats.get("raw_fact_count", 0) or 0) + len(facts)
    return facts


@cython.ccall
def materialize_direct_stack_incdec_instructions_8616(
    codegen: StructuredAstValue, project: StructuredAstValue | None = None, function: StructuredAstValue | None = None
) -> cython.bint:
    """Materialize direct BP-relative stack INC/DEC effects at their tagged C node."""
    root: object
    fact: object
    debug_stack_noise = bool(os.environ.get("INERTIA_DEBUG_STACK_NOISE"))
    if project is None:
        project = getattr(codegen, "project", None)
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if project is None or root is None:
        if debug_stack_noise:
            log.warning("[direct-stack-update] unavailable project_or_root changed=False")
        return False
    function = _resolve_update_function_8616(codegen, project, function)
    if function is None:
        if debug_stack_noise:
            log.warning("[direct-stack-update] unavailable function changed=False")
        return False

    stats = _stack_update_stats_8616(codegen)
    facts = _filtered_stack_update_facts_8616(codegen, project, function, stats, debug_stack_noise, root)
    if not facts:
        if debug_stack_noise:
            log.warning(
                "[direct-stack-update] function=%#x facts=0 changed=False stats=%r",
                getattr(function, "addr", -1) or -1,
                stats,
            )
        _record_direct_stack_update_lane_8616(codegen, stats)
        return False

    run = _StackIncdecRun8616(
        codegen=codegen,
        project=project,
        function=function,
        root=root,
        stats=stats,
        debug_stack_noise=debug_stack_noise,
        query_index=StructuredAstQueryIndex8616.build(root),
    )
    for fact in facts:
        run.materialize_fact_8616(fact, facts)

    if run.changed:
        with contextlib.suppress(Exception):
            codegen.cfunc.body = root
        with contextlib.suppress(Exception):
            codegen.cfunc.statements = root
        with contextlib.suppress(Exception):
            codegen.cfunc.stmt = root
    _record_direct_stack_update_lane_8616(codegen, stats)
    return run.changed


@cython.dataclasses.dataclass
class _DirectStackReloadFrame8616:
    """Shared per-pass state for register-reload materialization."""

    register_use_missing: object = field(default_factory=set)
    query_index: StructuredAstValue = None
    candidate_index: StructuredAstValue = None
    register_names: frozenset[str] = frozenset()
    timers: object = field(
        default_factory=lambda: {
            "tagged_reload_match": 0.0,
            "register_use_insert": 0.0,
            "visible_guard": 0.0,
        }
    )
