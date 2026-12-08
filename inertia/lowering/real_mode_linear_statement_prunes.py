# cython: language_level=3, infer_types=True
"""Statement-list pruning of materialized direct stack moves.

Layer: Types/Lowering.
Responsibility: remove frame prologue, duplicate, unsupported function-pointer and consumed signed-idiv
stack move assignments and restore the same-block move order.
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

import contextlib
import operator
import os
from collections.abc import Callable
from typing import cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from capstone.x86_const import X86_INS_CALL, X86_INS_LCALL

from inertia.lowering.structured_tags import copy_structured_tags_8616

from .frame_instruction_evidence import canonical_frame_instruction_addresses_8616
from .frame_register_carriers import collect_frame_register_carriers_8616
from .real_mode_linear_call_frame_prunes import (
    _collect_function_pointer_allowed_sources_8616,
    _frame_setup_addr_8616,
    _instruction_addr_range_in_node_8616,
    _instruction_by_addr_map_8616,
    _preceding_instruction_addr_in_node_8616,
    _prove_frame_entry_carrier_8616,
    _same_instruction_block_8616,
    _strict_same_instruction_block_8616,
)
from .real_mode_linear_contracts import (
    AngrProjectValue,
    DirectStackMoveExpressionOp8616,
    DirectStackMoveFact8616,
    DirectStackMoveSourceKind8616,
    DirectStackUpdateFact8616,
    FramePrologueCarrierPrune8616,
    StructuredAstValue,
    StructuredCodegenValue,
    _boundary_tuple_8616,
    _FramePrologueCarrierPruneOwner8616,
    _record_semantic_lane_8616,
    log,
)
from .real_mode_linear_expressions import _iter_structured_c_nodes_8616
from .real_mode_linear_low_half import (
    _is_same_stack_update_assignment_8616,
    _same_stack_cvar_8616,
    _same_stack_move_rhs_8616,
    _stack_cvar_identity_8616,
)
from .real_mode_linear_mov_evidence import _direct_stack_update_instruction_facts_8616
from .real_mode_linear_mov_exprs import _direct_stack_update_source_expr_8616, _resolve_direct_stack_update_cvar_8616
from .real_mode_linear_mov_facts import _direct_stack_move_instruction_facts_for_codegen_8616
from .real_mode_linear_stack_cvars import (
    _candidate_ins_addrs_8616,
    _expr_has_binary_op_8616,
    _is_same_global_update_assignment_8616,
    _node_has_instruction_address_8616,
)


@cython.ccall
def _insertion_point_has_global_update_assignment_8616(
    statements: object,
    insert_index: cython.longlong,
    project: AngrProjectValue,
    dst_cvar: StructuredAstValue,
    delta: cython.longlong,
    ins_addr: cython.longlong,
) -> cython.bint:
    if insert_index > 0:
        previous_assignment = _last_transparent_assignment_8616(statements[insert_index - 1])
        if _node_has_instruction_address_8616(
            previous_assignment, project, ins_addr
        ) and _is_same_global_update_assignment_8616(previous_assignment, dst_cvar, delta):
            return True
    if insert_index < len(statements):
        next_assignment = _first_transparent_assignment_8616(statements[insert_index])
        if _node_has_instruction_address_8616(
            next_assignment, project, ins_addr
        ) and _is_same_global_update_assignment_8616(next_assignment, dst_cvar, delta):
            return True
    return False


def prune_frame_prologue_stack_assignments_8616(
    project: AngrProjectValue,
    codegen: StructuredCodegenValue,
    *,
    function: StructuredAstValue | None = None,
) -> cython.bint:
    """Consume exact C carriers for a canonical BP frame and its teardown.

    A matching structured carrier for ``push bp`` or ``mov bp, sp`` proves that
    instruction tags and the decoded entry pair agree. Only then are
    assignments owned by the entry pair and contiguous
    ``mov sp, bp; pop bp; ret`` sequences consumed, and only if their scalar
    definitions have no surviving uses outside the complete frame group.
    """
    cfunc: object
    func_addr: object
    function_addr: object
    previous_result: object
    root: object
    cfunc = getattr(codegen, "cfunc", None)
    root = getattr(cfunc, "statements", None)
    if root is None:
        return False
    if function is None:
        func_addr = getattr(cfunc, "addr", None)
        with contextlib.suppress(Exception):
            function = project.kb.functions.function(addr=func_addr, create=False)
    function_addr = getattr(function, "addr", None)
    if function is None or not isinstance(function_addr, int):
        return False

    insn_by_addr = _instruction_by_addr_map_8616(project, function)
    setup_addr = _frame_setup_addr_8616(project, function_addr, insn_by_addr)
    frame_instruction_addresses = canonical_frame_instruction_addresses_8616(
        insn_by_addr,
        function_addr,
    )
    register_carriers = collect_frame_register_carriers_8616(root, project, function_addr)
    entry_carrier_proven = _prove_frame_entry_carrier_8616(
        root,
        project,
        codegen,
        function_addr,
        setup_addr,
        frame_instruction_addresses,
        register_carriers,
    )
    register_carriers = register_carriers.with_frame_proof(entry_carrier_proven)
    if register_carriers.raw_fact_count:
        _record_semantic_lane_8616(
            codegen,
            name="frame-prologue-register-carriers",
            raw=register_carriers.raw_fact_count,
            normalized=register_carriers.normalized_fact_count,
            classified=register_carriers.classified_fact_count,
            materialized=register_carriers.materialized_count,
            failures=register_carriers.failure_count,
        )

    raw_count = 0
    normalized_count = 0
    classified_count = 0

    def is_prologue_carrier(statement: StructuredAstValue) -> cython.bint:
        """Classify one assignment owned by the proven canonical BP frame."""
        tags: object
        nonlocal raw_count, normalized_count, classified_count
        if not entry_carrier_proven or not isinstance(statement, structured_c.CAssignment):
            return False
        tags = copy_structured_tags_8616(statement.tags)
        ins_addr = tags.get("ins_addr") if tags is not None else None
        if ins_addr not in frame_instruction_addresses:
            return False
        raw_count += 1
        normalized_count += 1
        classified_count += 1
        return True

    pruner = _StatementListPruner8616(drop=is_prologue_carrier, seen=set())
    pruner.visit(root)
    materialized_count = pruner.removed
    evidence_owner = cast(_FramePrologueCarrierPruneOwner8616, codegen)
    try:
        previous_result = evidence_owner._inertia_frame_prologue_carrier_prune_8616
    except AttributeError:
        previous_result = None
    if (
        previous_result is not None
        and raw_count == 0
        and normalized_count == 0
        and classified_count == 0
        and materialized_count == 0
    ):
        return False

    result = FramePrologueCarrierPrune8616(
        raw_fact_count=raw_count,
        normalized_fact_count=normalized_count,
        classified_fact_count=classified_count,
        materialized_count=materialized_count,
        failure_count=max(classified_count - materialized_count, 0),
    )
    evidence_owner._inertia_frame_prologue_carrier_prune_8616 = result
    _record_semantic_lane_8616(
        codegen,
        name="frame-prologue-carrier-prune",
        raw=raw_count,
        normalized=normalized_count,
        classified=classified_count,
        materialized=materialized_count,
        failures=result.failure_count,
    )
    return materialized_count > 0


def _list_has_stack_move_assignment_8616(
    statements: object, dst_cvar: StructuredAstValue, source_expr: StructuredAstValue
) -> cython.bint:
    return any(_is_same_stack_move_assignment_8616(stmt, dst_cvar, source_expr) for stmt in iter(statements))


@cython.ccall
def _tree_has_stack_move_assignment_8616(
    root: StructuredAstValue, dst_cvar: StructuredAstValue, source_expr: StructuredAstValue
) -> cython.bint:
    child: object
    attr: object
    node: object
    if _is_same_stack_move_assignment_8616(root, dst_cvar, source_expr):
        return True
    for node in _iter_structured_c_nodes_8616(root):
        if _is_same_stack_move_assignment_8616(node, dst_cvar, source_expr):
            return True
        for attr in ("initializer", "init", "iterator", "iteration"):
            child = getattr(node, attr, None)
            if child is not None and _is_same_stack_move_assignment_8616(
                _first_transparent_assignment_8616(child),
                dst_cvar,
                source_expr,
            ):
                return True
    return False


def _prune_unsupported_function_pointer_stack_move_assignments_8616(
    root: StructuredAstValue,
    codegen: StructuredAstValue,
    facts: object,
) -> cython.longlong:
    """Drop untagged stack writes contradicted by direct function-pointer MOV facts."""
    allowed_sources, direct_write_addrs = _collect_function_pointer_allowed_sources_8616(
        codegen, facts
    )
    if not allowed_sources:
        return 0

    def assignment_is_unsupported(stmt: StructuredAstValue) -> cython.bint:
        """Return whether an untagged stack write contradicts direct MOV evidence."""
        tags: object
        allowed_source: object
        if not isinstance(stmt, structured_c.CAssignment):
            return False
        dst_identity = _stack_cvar_identity_8616(stmt.lhs)
        if dst_identity not in allowed_sources:
            return False
        tags = copy_structured_tags_8616(stmt.tags)
        if (
            tags is not None
            and isinstance(tagged_addr := tags.get("ins_addr"), int)
            and tagged_addr in direct_write_addrs.get(dst_identity, set())
        ):
            return False
        rhs = stmt.rhs
        for allowed_source in allowed_sources[dst_identity]:
            if _same_stack_move_rhs_8616(rhs, allowed_source):
                return False
        return True

    pruner = _StatementListPruner8616(
        drop=assignment_is_unsupported,
        seen=set(),
        child_attrs=("body", "else_node", "initializer", "init", "iteration", "iterator"),
    )
    pruner.visit(root)
    return pruner.removed


def prune_unsupported_function_pointer_stack_move_assignments_8616(
    codegen: StructuredAstValue,
    project: StructuredAstValue | None = None,
    function: StructuredAstValue | None = None,
) -> cython.bint:
    """Prune function-pointer stack writes only when contradicted by direct MOV facts."""
    func_addr: object
    root: object
    stats: object
    if project is None:
        project = getattr(codegen, "project", None)
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if project is None or root is None:
        return False
    if function is None:
        func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
        with contextlib.suppress(Exception):
            function = project.kb.functions.function(addr=func_addr, create=False)
    if function is None:
        return False
    facts = _direct_stack_move_instruction_facts_for_codegen_8616(
        codegen,
        project,
        function,
    )
    if not facts:
        return False
    stats = getattr(codegen, "_inertia_direct_stack_move_lowering_8616", None)
    if not isinstance(stats, dict):
        stats = {
            "raw_fact_count": 0,
            "classified_fact_count": 0,
            "materialized_count": 0,
            "already_materialized_count": 0,
            "failure_count": 0,
        }
        codegen._inertia_direct_stack_move_lowering_8616 = stats
    pruned = _prune_unsupported_function_pointer_stack_move_assignments_8616(root, codegen, facts)
    if pruned <= 0:
        return False
    stats["raw_fact_count"] = int(stats.get("raw_fact_count", 0) or 0) + len(facts)
    stats["classified_fact_count"] = int(stats.get("classified_fact_count", 0) or 0) + len(facts)
    stats["materialized_count"] = int(stats.get("materialized_count", 0) or 0) + pruned
    stats["unsupported_function_pointer_assignment_pruned_count"] = (
        int(stats.get("unsupported_function_pointer_assignment_pruned_count", 0) or 0) + pruned
    )
    evidence = _boundary_tuple_8616(getattr(codegen, "_inertia_direct_stack_move_evidence_8616", ()) or ())
    evidence_items = tuple(
        (
            ("dst_offset", fact.dst_offset),
            ("width", fact.width),
            ("source_kind", fact.source_kind),
            ("source_value", fact.source_value),
            ("source_offset", fact.source_offset),
            ("ins_addr", fact.ins_addr),
        )
        for fact in iter(facts)
    )
    codegen._inertia_direct_stack_move_evidence_8616 = tuple(dict.fromkeys(evidence + evidence_items))
    with contextlib.suppress(Exception):
        codegen.cfunc.body = root
    return True


@cython.ccall
def _is_same_stack_move_assignment_8616(
    stmt: StructuredAstValue, dst_cvar: StructuredAstValue, source_expr: StructuredAstValue
) -> cython.bint:
    return (
        isinstance(stmt, structured_c.CAssignment)
        and _same_stack_cvar_8616(getattr(stmt, "lhs", None), dst_cvar)
        and _same_stack_move_rhs_8616(getattr(stmt, "rhs", None), source_expr)
    )


@cython.ccall
def _is_same_stack_move_assignment_surface_8616(
    actual: StructuredAstValue,
    expected: StructuredAstValue,
) -> cython.bint:
    """Return whether equivalent assignments already use the canonical storage surface."""
    if not isinstance(expected, structured_c.CAssignment) or not _is_same_stack_move_assignment_8616(
        actual,
        expected.lhs,
        expected.rhs,
    ):
        return False
    if not isinstance(actual.lhs, structured_c.CVariable) or not isinstance(
        expected.lhs,
        structured_c.CVariable,
    ):
        return True
    return (
        actual.lhs.variable is expected.lhs.variable
        and actual.lhs.unified_variable is expected.lhs.unified_variable
    )


def _removable_tagged_stack_move_assignment_count_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    dst_cvar: StructuredAstValue,
    source_expr: StructuredAstValue,
) -> cython.longlong:
    """Count exact tagged stack assignments stored in mutable statement lists."""
    count = 0
    seen: set[cython.longlong] = set()

    def visit(node: object) -> None:
        """Count matches reachable through the same mutable lists as removal."""
        pairs: object
        statements: object
        _condition: object
        attr: object
        body: object
        stmt: object
        nonlocal count
        if node is None or id(node) in seen:
            return
        seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            for stmt in tuple(statements):
                if (
                    isinstance(stmt, structured_c.CAssignment)
                    and _is_same_stack_move_assignment_8616(stmt, dst_cvar, source_expr)
                    and _node_has_instruction_address_8616(stmt, project, ins_addr)
                ):
                    count += 1
                    continue
                visit(stmt)
        for attr in ("body", "else_node"):
            visit(getattr(node, attr, None))
        pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                visit(body)

    visit(root)
    return count


def _remove_tagged_stack_move_assignments_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    dst_cvar: StructuredAstValue,
    source_expr: StructuredAstValue,
) -> cython.longlong:
    """Remove exact late tagged assignments after a proven relocation."""
    removed = 0
    seen: set[cython.longlong] = set()

    def visit(node: object) -> None:
        """Prune matching assignments from mutable structured statement lists."""
        pairs: object
        statements: object
        _condition: object
        attr: object
        body: object
        stmt: object
        nonlocal removed
        if node is None or id(node) in seen:
            return
        seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            kept = []
            for stmt in tuple(statements):
                if (
                    isinstance(stmt, structured_c.CAssignment)
                    and _is_same_stack_move_assignment_8616(stmt, dst_cvar, source_expr)
                    and _node_has_instruction_address_8616(stmt, project, ins_addr)
                ):
                    removed += 1
                    continue
                kept.append(stmt)
                visit(stmt)
            statements[:] = kept
        for attr in ("body", "else_node"):
            visit(getattr(node, attr, None))
        pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                visit(body)

    visit(root)
    return removed


@cython.dataclasses.dataclass
class _StatementListPruner8616:
    """Prune matching assignments from executable structured statement lists."""

    drop: Callable[[StructuredAstValue], cython.bint]
    seen: object
    child_attrs: tuple[str, ...] = ("body", "else_node")
    removed: cython.longlong = 0

    @cython.ccall
    def visit(self, node: object) -> None:
        """Prune matching statements, then recurse into nested containers."""
        statements: object
        stmt: object
        if node is None or id(node) in self.seen:
            return
        if not type(node).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
            return
        self.seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            kept: list[StructuredAstValue] = []
            for stmt in tuple(statements):
                if self.drop(stmt):
                    self.removed += 1
                    continue
                kept.append(stmt)
                self.visit(stmt)
            statements[:] = kept
        self._visit_children_8616(node)

    @cython.ccall
    def _visit_children_8616(self, node: StructuredAstValue) -> None:
        """Recurse into the configured child links and condition/body pairs."""
        child: object
        pairs: object
        _condition: object
        attr: object
        body: object
        for attr in self.child_attrs:
            with contextlib.suppress(Exception):
                child = getattr(node, attr, None)
            if child is not None:
                self.visit(child)
        pairs = getattr(node, "condition_and_nodes", None)
        if pairs:
            for _condition, body in tuple(pairs):
                self.visit(body)


def _remove_duplicate_stack_move_assignments_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    dst_cvar: StructuredAstValue,
    source_expr: StructuredAstValue,
    preserved_assignment: StructuredAstValue,
) -> cython.longlong:
    """Remove exact stale copies after a binary-proven loop-entry relocation.

    Regeneration may discard the original instruction tag while retaining the
    assignment.  An exact untagged copy is therefore removable here, but an
    assignment owned by a different instruction remains independent evidence.
    """
    candidate_addrs = _candidate_ins_addrs_8616(project, ins_addr)

    def is_duplicate(stmt: StructuredAstValue) -> cython.bint:
        """Return whether a statement is the relocated store's stale carrier."""
        tagged_addr: object
        tags: object
        if stmt is preserved_assignment or not _is_same_stack_move_assignment_8616(
            stmt, dst_cvar, source_expr
        ):
            return False
        tags = copy_structured_tags_8616(stmt.tags)
        if tags is None:
            return True
        tagged_addr = tags.get("ins_addr")
        if not isinstance(tagged_addr, int):
            tagged_addr = tags.get("inertia_relocated_from_ins_addr")
        return not isinstance(tagged_addr, int) or tagged_addr in candidate_addrs

    pruner = _StatementListPruner8616(drop=is_duplicate, seen=set())
    pruner.visit(root)
    return pruner.removed


def _remove_consumed_signed_idiv_store_assignments_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackMoveFact8616,
    dst_cvar: StructuredAstValue,
    preserved_assignment: StructuredAstValue,
) -> cython.longlong:
    """Remove the exact remainder store consumed by a callsite assignment.

    Lowering may first rewrite the binary remainder-store instruction through
    an SSA call-result carrier, then replace the exact call statement with the
    complete signed-remainder assignment.  The latter assignment consumes the
    former store.  Only an exact machine-tagged write to the proven destination
    with a modulo RHS is removable; untagged and independently tagged writes
    remain executable evidence.
    """
    if (
        fact.source_kind
        is not DirectStackMoveSourceKind8616.SIGNED_IDIV_REMAINDER
        or not isinstance(fact.ins_addr, int)
    ):
        return 0

    def is_consumed_store(statement: StructuredAstValue) -> cython.bint:
        """Return whether the statement is the consumed tagged remainder store."""
        return (
            statement is not preserved_assignment
            and isinstance(statement, structured_c.CAssignment)
            and _same_stack_cvar_8616(statement.lhs, dst_cvar)
            and _node_has_instruction_address_8616(
                statement,
                project,
                fact.ins_addr,
            )
            and _expr_has_binary_op_8616(
                statement.rhs,
                DirectStackMoveExpressionOp8616.MOD,
            )
        )

    pruner = _StatementListPruner8616(drop=is_consumed_store, seen=set())
    pruner.visit(root)
    return pruner.removed


@cython.ccall
def _collect_later_stack_update_candidates_8616(
    codegen: StructuredCodegenValue,
    project: AngrProjectValue,
    function: StructuredAstValue,
    fact: DirectStackMoveFact8616,
) -> object:
    """Collect same-block stack updates that follow the move instruction."""
    update_cvar: object
    update_source: object
    update_fact: object
    update_candidates: list[
        tuple[DirectStackUpdateFact8616, StructuredAstValue, StructuredAstValue]
    ] = []
    for update_fact in _direct_stack_update_instruction_facts_8616(project, function):
        same_block = _strict_same_instruction_block_8616(
            project,
            function,
            update_fact.ins_addr,
            fact.ins_addr,
        )
        if update_fact.ins_addr <= fact.ins_addr or not same_block:
            continue
        update_cvar = _resolve_direct_stack_update_cvar_8616(
            codegen,
            update_fact.offset,
            update_fact.width,
        )
        if (
            update_cvar is None
            or not isinstance(fact.source_index_offset, int)
            or operator.ne(fact.source_index_offset, update_fact.offset)
        ):
            continue
        update_source = _direct_stack_update_source_expr_8616(
            codegen,
            update_fact,
        )
        if update_source is not None:
            update_candidates.append((update_fact, update_cvar, update_source))
    return update_candidates


def _locate_move_update_positions_8616(
    root: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_expr: StructuredAstValue,
    source_expr: StructuredAstValue,
    update_cvar: StructuredAstValue,
    update_fact: StructuredAstValue,
    update_source: StructuredAstValue,
) -> tuple[
    list[tuple[cython.longlong, list[StructuredAstValue], cython.longlong]],
    list[tuple[cython.longlong, list[StructuredAstValue], cython.longlong]],
]:
    """Return render-order locations of the move and update assignments."""
    index: object
    node: object
    statement: object
    move_locations: list[tuple[cython.longlong, list[StructuredAstValue], cython.longlong]] = []
    update_locations: list[tuple[cython.longlong, list[StructuredAstValue], cython.longlong]] = []
    render_order = 0
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CStatements):
            continue
        statements = node.statements
        for index, statement in enumerate(statements):
            if _is_same_stack_move_assignment_8616(
                statement,
                dst_expr,
                source_expr,
            ):
                move_locations.append((render_order, statements, index))
            if _is_same_stack_update_assignment_8616(
                statement,
                update_cvar,
                update_fact.delta,
                update_source,
                update_fact.operation,
            ):
                update_locations.append((render_order, statements, index))
            render_order += 1
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE") and (
            any(location[1] is statements for location in iter(move_locations))
            or any(location[1] is statements for location in iter(update_locations))
        ):
            log.warning(
                "[direct-stack-move-order] move=%#x container=%#x",
                fact.ins_addr,
                id(node),
            )
    return move_locations, update_locations


def _restore_same_block_stack_move_order_8616(
    root: StructuredAstValue,
    codegen: StructuredCodegenValue,
    project: AngrProjectValue,
    function: StructuredAstValue,
    fact: DirectStackMoveFact8616,
    dst_expr: StructuredAstValue,
    source_expr: StructuredAstValue,
) -> cython.bint:
    """Restore a same-block aggregate read before its later stack-slot update."""
    moved: object
    update_candidates = _collect_later_stack_update_candidates_8616(
        codegen, project, function, fact
    )
    if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
        log.warning(
            "[direct-stack-move-order] move=%#x updates=%r",
            fact.ins_addr,
            tuple(
                (candidate.ins_addr, candidate.offset, candidate.delta)
                for candidate, _cvar, _source in iter(update_candidates)
            ),
        )
    if len(update_candidates) != 1:
        return False
    update_fact, update_cvar, update_source = update_candidates[0]
    move_locations, update_locations = _locate_move_update_positions_8616(
        root, fact, dst_expr, source_expr, update_cvar, update_fact, update_source
    )
    if (
        len(move_locations) != 1
        or len(update_locations) != 1
        or update_locations[0][0] >= move_locations[0][0]
    ):
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                "[direct-stack-move-order] move=%#x move_locations=%d update_locations=%d",
                fact.ins_addr,
                len(move_locations),
                len(update_locations),
            )
        return False
    _move_order, move_statements, move_index = move_locations[0]
    _update_order, update_statements, update_index = update_locations[0]
    moved = move_statements.pop(move_index)
    if move_statements is update_statements and move_index < update_index:
        update_index -= 1
    update_statements.insert(update_index, moved)
    return True


@cython.ccall
def _first_transparent_assignment_8616(stmt: object, seen: object = None) -> StructuredAstValue:
    found: object
    attr: object
    child: object
    if seen is None:
        seen = set()
    if stmt is None or id(stmt) in seen:
        return None
    seen.add(id(stmt))
    if isinstance(stmt, structured_c.CAssignment):
        return stmt
    for attr in ("initializer", "init", "iterator", "iteration"):
        if hasattr(stmt, attr):
            with contextlib.suppress(Exception):
                found = _first_transparent_assignment_8616(getattr(stmt, attr), seen)
                if found is not None:
                    return found
    if not isinstance(stmt, structured_c.CStatements):
        return None
    for child in _boundary_tuple_8616(getattr(stmt, "statements", ()) or ()):
        found = _first_transparent_assignment_8616(child, seen)
        if found is not None:
            return found
    return None


@cython.ccall
def _last_transparent_assignment_8616(stmt: object, seen: object = None) -> StructuredAstValue:
    found: object
    attr: object
    child: object
    if seen is None:
        seen = set()
    if stmt is None or id(stmt) in seen:
        return None
    seen.add(id(stmt))
    if isinstance(stmt, structured_c.CAssignment):
        return stmt
    for attr in ("iteration", "iterator", "init", "initializer"):
        if hasattr(stmt, attr):
            with contextlib.suppress(Exception):
                found = _last_transparent_assignment_8616(getattr(stmt, attr), seen)
                if found is not None:
                    return found
    if not isinstance(stmt, structured_c.CStatements):
        return None
    for child in reversed(_boundary_tuple_8616(getattr(stmt, "statements", ()) or ())):
        found = _last_transparent_assignment_8616(child, seen)
        if found is not None:
            return found
    return None


@cython.ccall
def _insertion_point_has_stack_move_assignment_8616(
    statements: object,
    insert_index: cython.longlong,
    dst_cvar: StructuredAstValue,
    source_expr: StructuredAstValue,
) -> cython.bint:
    if insert_index > 0:
        previous_assignment = _last_transparent_assignment_8616(statements[insert_index - 1])
        if _is_same_stack_move_assignment_8616(previous_assignment, dst_cvar, source_expr):
            return True
    if insert_index < len(statements):
        next_assignment = _first_transparent_assignment_8616(statements[insert_index])
        if _is_same_stack_move_assignment_8616(next_assignment, dst_cvar, source_expr):
            return True
    return False


@cython.dataclasses.dataclass
class _InsertAfterNearestPreceding8616:
    """Find and use the nearest preceding tagged statement eligible for insertion."""

    root: StructuredAstValue
    project: StructuredAstValue
    ins_addr: StructuredAstValue
    function: StructuredAstValue
    require_known_block: StructuredAstValue
    dst_cvar: StructuredAstValue
    source_expr: StructuredAstValue
    seen: StructuredAstValue
    best: StructuredAstValue = None

    @cython.ccall
    def visit(self, node: object, depth: cython.longlong) -> None:
        """Find the nearest preceding tagged statement eligible for insertion."""
        statements: object
        if node is None or id(node) in self.seen:
            return
        self.seen.add(id(node))
        statements = getattr(node, "statements", None)
        if isinstance(statements, list) and self._visit_statements_8616(statements, depth):
            return
        self._visit_control_links_8616(node, depth)

    @cython.ccall
    def _same_block_8616(self, stmt_addr: cython.longlong) -> cython.bint:
        """Return whether the candidate predecessor shares the target block."""
        if self.function is None:
            return not self.require_known_block
        if self.require_known_block:
            return _strict_same_instruction_block_8616(
                self.project, self.function, stmt_addr, self.ins_addr
            )
        return _same_instruction_block_8616(self.project, self.function, stmt_addr, self.ins_addr)

    @cython.ccall
    def _visit_statements_8616(self, statements: object, depth: cython.longlong) -> cython.bint:
        """Score each preceding tagged statement; True aborts on existing update."""
        index: object
        stmt: object
        if _list_has_stack_move_assignment_8616(statements, self.dst_cvar, self.source_expr):
            self.root._inertia_stack_mov_assignment_already_present_8616 = True
            return True
        for index, stmt in enumerate(tuple(statements)):
            self._score_statement_8616(statements, index, stmt, depth)
            self.visit(stmt, depth + 1)
        return False

    @cython.ccall
    def _score_statement_8616(
        self,
        statements: object,
        index: cython.longlong,
        stmt: StructuredAstValue,
        depth: cython.longlong,
    ) -> None:
        """Update the best insertion point when this predecessor is nearer."""
        stmt_addr = _preceding_instruction_addr_in_node_8616(stmt, self.project, self.ins_addr, set())
        if not (isinstance(stmt_addr, int) and stmt_addr < self.ins_addr):
            return
        same_block = self._same_block_8616(stmt_addr)
        if not same_block and os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                "[direct-stack-mov-insert-after] skip predecessor different-block ins=%#x pred=%#x dst=%s",
                self.ins_addr,
                stmt_addr,
                _stack_cvar_identity_8616(self.dst_cvar),
            )
        if same_block and (
            self.best is None
            or stmt_addr > self.best[0]
            or (operator.eq(stmt_addr, self.best[0]) and depth > self.best[1])
        ):
            self.best = (
                stmt_addr,
                depth,
                statements,
                index,
                isinstance(
                    stmt, (structured_c.CForLoop, structured_c.CWhileLoop, structured_c.CDoWhileLoop)
                ),
            )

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
def _insert_after_nearest_preceding_tagged_statement_8616(
    root: StructuredAstValue,
    project: StructuredAstValue,
    ins_addr: cython.longlong,
    assignment: StructuredAstValue,
    *,
    function: StructuredAstValue | None = None,
    require_known_block: cython.bint = False,
    refuse_loop_container_predecessor: cython.bint = False,
) -> cython.bint:
    inserter = _InsertAfterNearestPreceding8616(
        root=root,
        project=project,
        ins_addr=ins_addr,
        function=function,
        require_known_block=require_known_block,
        dst_cvar=getattr(assignment, "lhs", None),
        source_expr=getattr(assignment, "rhs", None),
        seen=set(),
    )
    inserter.visit(root, 0)
    if inserter.best is None:
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning(
                "[direct-stack-mov-insert-after] no predecessor ins=%#x dst=%s source=%s",
                ins_addr,
                _stack_cvar_identity_8616(inserter.dst_cvar),
                _stack_cvar_identity_8616(inserter.source_expr),
            )
        return False
    _stmt_addr, _depth, statements, index, stmt_is_loop = inserter.best
    if refuse_loop_container_predecessor and stmt_is_loop:
        return False
    if _insertion_point_has_stack_move_assignment_8616(
        statements, index + 1, inserter.dst_cvar, inserter.source_expr
    ):
        root._inertia_stack_mov_assignment_already_present_8616 = True
        return False
    statements.insert(index + 1, assignment)
    if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
        log.warning(
            "[direct-stack-mov-insert-after] insert ins=%#x pred=%#x depth=%d dst=%s source=%s",
            ins_addr,
            _stmt_addr,
            _depth,
            _stack_cvar_identity_8616(inserter.dst_cvar),
            _stack_cvar_identity_8616(inserter.source_expr),
        )
    return True


@cython.ccall
def _insert_between_structured_siblings_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    assignment: StructuredAstValue,
) -> cython.bint:
    """Insert only when one unique structured sibling boundary encloses the instruction."""
    left_range: object
    right_range: object
    node: object
    if not isinstance(assignment, structured_c.CAssignment):
        return False
    candidates: list[tuple[list[StructuredAstValue], cython.longlong]] = []
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CStatements):
            continue
        statements = node.statements
        for index in range(len(statements) - 1):
            left_range = _instruction_addr_range_in_node_8616(
                statements[index],
                project,
                ins_addr,
            )
            right_range = _instruction_addr_range_in_node_8616(
                statements[index + 1],
                project,
                ins_addr,
            )
            if (
                left_range is not None
                and right_range is not None
                and left_range[1] < ins_addr < right_range[0]
            ):
                candidates.append((statements, index + 1))
    if len(candidates) != 1:
        return False
    statements, insertion_index = candidates[0]
    if _insertion_point_has_stack_move_assignment_8616(
        statements,
        insertion_index,
        assignment.lhs,
        assignment.rhs,
    ):
        root._inertia_stack_mov_assignment_already_present_8616 = True
        return False
    statements.insert(insertion_index, assignment)
    return True


@cython.ccall
def _direct_call_addr_before_stack_store_8616(
    project: AngrProjectValue, function: object, stmt_addr: cython.longlong, store_addr: cython.longlong
) -> int | None:
    best: object
    addr: object
    insn: object
    if function is None or stmt_addr >= store_addr:
        return None
    insn_by_addr = _instruction_by_addr_map_8616(project, function)
    best = None
    for addr, insn in insn_by_addr.items():
        if not (addr < store_addr):
            continue
        if getattr(insn, "id", None) not in {X86_INS_CALL, X86_INS_LCALL}:
            continue
        if not _same_instruction_block_8616(project, function, addr, store_addr):
            continue
        if best is None or addr > best:
            best = addr
    if best is None or not (best < stmt_addr < store_addr):
        return None
    return best
