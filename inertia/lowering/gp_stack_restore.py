# cython: language_level=3, infer_types=True
"""Materialize Alias-proven 16-bit GP saves and restores.

Layer: Types/Lowering.
Responsibility: consume exact stack-byte provenance and bind the structured
PUSH stores and POP register write to one coherent architectural GP lane.
Consumes alias, widening, and typed facts.
Do not recover semantics from COD, source, assembly, or rendered C text.

Dynamic boundary: angr structured-C nodes and codegen attachments expose
version-dependent child containers and tags.
"""

from __future__ import annotations

import builtins
import copy
import dataclasses
import logging
import operator
import os
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimStackVariable
from archinfo import Arch

from inertia.alias.segment_stack_restore import (
    SegmentStackRestoreArtifact8616,
    SegmentStackRestoreFact8616,
    SegmentStackRestoreVerdict8616,
)
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616, _replace_c_children_8616, iter_c_direct_children_8616
from inertia.pipeline.errors import PipelineHardError

from .gp_adjusted_restore import adjusted_restore
from .gp_constant_restore import ConstantRestorePublication8616, publish_constant_gp_restore_8616
from .gp_embedded_reload import embedded_reload
from .gp_register_state import runtime_gp_state_expr_8616
from .gp_stack_local_reload import (
    has_consumed_gp_local_reload_8616,
    has_materialized_gp_local_reload_8616,
)
from .gp_stack_local_return import has_materialized_gp_local_return_8616
from .gp_stack_restore_identity import (
    _entry_sp_byte_offset_8616,
    has_materialized_gp_stack_bytes_8616,
    matches_gp_restore_stack_bytes_8616,
)
from .gp_terminal_restore import publish_terminal_restore
from .gp_unchanged_restore import unchanged_restore
from .segment_access_policy import instruction_addrs_from_node_8616

__all__ = [
    "GPStackRestoreLoweringStats8616",
    "materialize_gp_stack_restores_8616",
]

_GP_STACK_SAVE_ANCHOR_TAG_8616 = "inertia_x86_16_gp_stack_save_anchor"

class _Project8616(Protocol):
    """Project boundary required for exact register shapes."""

    arch: Arch


class _CFunction8616(Protocol):
    """Structured function surface consumed by this lowering owner."""

    addr: cython.longlong
    statements: object
    unified_local_vars: dict[object, set[tuple[structured_c.CVariable, object]]]
    variables_in_use: dict[object, structured_c.CVariable]


class _CodegenBoundary8616(Protocol):
    """Owned attachments and third-party fields used by this pass."""

    cfunc: _CFunction8616 | None
    project: _Project8616 | None
    _inertia_stack_register_restore_artifact_8616: SegmentStackRestoreArtifact8616
    _inertia_gp_stack_restore_lowering_stats_8616: GPStackRestoreLoweringStats8616
    _inertia_gp_stack_restore_materialized_pairs_8616: object
    _inertia_gp_stack_restore_snapshots_8616: object


@dataclasses.dataclass(frozen=True, )
class GPStackRestoreLoweringStats8616:
    """Closed evidence census for exact GP stack save/restore lowering."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong

    @property
    def closed(self) -> cython.bint:
        """Return whether every classified fact reached a terminal lane."""
        return bool(
            operator.eq(self.raw_fact_count, self.normalized_fact_count)
            and operator.eq(self.normalized_fact_count, self.classified_fact_count)
            and operator.eq(self.classified_fact_count, self.materialized_count + self.failure_count)
        )


@cython.ccall
def _statement_containers_8616(root: object) -> tuple[structured_c.CStatements, ...]:
    """Return deterministic structured statement containers under one root."""
    return tuple(
        {
            id(node): node
            for node in iter((root, *tuple(_iter_c_nodes_deep_8616(root))))
            if isinstance(node, structured_c.CStatements)
        }.values()
    )


def _snapshot_insertion_point_8616(
    containers: tuple[structured_c.CStatements, ...],
    save_addr: cython.longlong,
    restore_addr: cython.longlong,
    restore_register: object,
) -> tuple[structured_c.CStatements, int] | None:
    """Find the unique earliest structured statement following a proven save."""
    container: object
    anchor_identity = (save_addr, restore_addr, restore_register)
    anchored: list[tuple[structured_c.CStatements, cython.longlong]] = []
    for container in containers:
        anchored_indices = tuple(
            index
            for index, statement in builtins.iter(enumerate(container.statements))
            if isinstance(getattr(statement, "tags", None), dict)
            and operator.eq(statement.tags.get(_GP_STACK_SAVE_ANCHOR_TAG_8616), anchor_identity)
        )
        if anchored_indices:
            anchored.append((container, min(anchored_indices)))
    unique_anchors = {(id(container), index) for container, index in iter(anchored)}
    if len(unique_anchors) == 1:
        return anchored[0]
    if unique_anchors:
        return None

    candidates = _snapshot_insertion_candidates_8616(containers, save_addr, restore_addr)
    if not candidates:
        return None
    best_score = min(candidate[:3] for candidate in iter(candidates))
    owners = tuple(candidate for candidate in iter(candidates) if operator.eq(candidate[:3], best_score))
    unique = {(id(container), index) for _addr, _span, _size, container, index in iter(owners)}
    if len(unique) != 1:
        return None
    _addr, _size, _span, container, index = owners[0]
    return container, index


def _snapshot_insertion_candidates_8616(
    containers: tuple[structured_c.CStatements, ...],
    save_addr: cython.longlong,
    restore_addr: cython.longlong,
) -> list[tuple[int, int, int, structured_c.CStatements, int]]:
    """Score each container holding a statement after the proven save."""
    container: object
    index: object
    statement: object
    candidates: list[tuple[cython.longlong, cython.longlong, cython.longlong, structured_c.CStatements, cython.longlong]] = []
    for container in containers:
        container_addrs = tuple(
            instruction_addrs_from_node_8616(statement)
            for statement in iter(container.statements)
        )
        following_indices: list[tuple[cython.longlong, cython.longlong]] = []
        for index, statement in enumerate(container.statements):
            if not isinstance(
                statement,
                (
                    structured_c.CAssignment,
                    structured_c.CFunctionCall,
                    structured_c.CReturn,
                ),
            ):
                continue
            statement_addrs = container_addrs[index]
            if not statement_addrs or min(statement_addrs) <= save_addr:
                continue
            following = tuple(
                address
                for address in iter(statement_addrs)
                if save_addr < address <= restore_addr
            )
            if following:
                following_indices.append((min(following), index))
        if following_indices:
            earliest_addr = min(address for address, _index in iter(following_indices))
            insertion_index = min(
                index for address, index in iter(following_indices) if address == earliest_addr
            )
            candidates.append(
                (
                    earliest_addr,
                    len(container.statements),
                    len(set().union(*container_addrs)),
                    container,
                    insertion_index,
                )
            )
    return candidates


def _snapshot_variable_8616(
    fact: SegmentStackRestoreFact8616,
    containers: tuple[structured_c.CStatements, ...],
    *,
    codegen: object,
    project: _Project8616,
    function_addr: cython.longlong,
) -> structured_c.CVariable:
    """Build an unpublished snapshot for the Alias-proven save range."""
    exact_exemplar: object
    naming_exemplar: object
    offset = min(cast(tuple[int, ...], fact.stack_offsets))
    exemplars = tuple(
        node
        for container in iter(containers)
        for node in builtins.iter(_iter_c_nodes_deep_8616(container))
        if isinstance(node, structured_c.CVariable)
        and isinstance(node.variable, SimStackVariable)
        and operator.eq(node.variable.offset, offset)
    )
    exact_exemplar = next(
        (node for node in iter(exemplars) if node.variable.size == 2),
        None,
    )
    naming_exemplar = exact_exemplar or next(iter(exemplars), None)
    if exact_exemplar is not None:
        variable = exact_exemplar.variable
    else:
        base = cast(SimStackVariable, naming_exemplar.variable).base if naming_exemplar is not None else "bp"
        # This local is a materialized value snapshot, not an unresolved SP
        # address placeholder inherited from its byte-sized backing view.
        name = f"gp_saved_{fact.saved_register}_{fact.saved_instruction_addr:x}"
        variable = SimStackVariable(
            offset,
            2,
            base=base,
            name=name,
            region=function_addr,
        )
    value_type = SimTypeShort(False).with_arch(project.arch)
    unified_variable = (
        exact_exemplar.unified_variable
        if exact_exemplar is not None
        else None
    )
    cvar = structured_c.CVariable(
        variable,
        unified_variable=unified_variable,
        variable_type=value_type,
        codegen=codegen,
    )
    return cvar


def _log_restore_refusal_8616(
    fact: SegmentStackRestoreFact8616,
    insertion: object,
    source: object,
    containers: tuple[structured_c.CStatements, ...],
) -> None:
    """Log a refused snapshot placement when debug output is enabled."""
    if not os.environ.get("INERTIA_DEBUG_GP_STACK_RESTORE"):
        return
    pass_times = os.environ.get("INERTIA_DEBUG_PASS_TIMES")
    if pass_times:
        with open(pass_times, "a") as _gpr_f:
            _gpr_f.write(
                f"[pass] GPR-refusal save={fact.saved_instruction_addr or 0:#x} restore={fact.restore_instruction_addr or 0:#x} reg={fact.restore_register} insertion={insertion is not None} source={source is not None}\n")
            for container in iter(containers):
                for statement in iter(container.statements):
                    _gpr_f.write(
                        f"[pass] GPR-stmt {type(statement).__name__} addrs={tuple(sorted(instruction_addrs_from_node_8616(statement)))}\n")
    logging.getLogger(__name__).warning(
        '[gp-stack-restore-refusal] pass-times dump written',
    )


def _log_no_replacement_refusal_8616(
    fact: SegmentStackRestoreFact8616,
    containers: tuple[structured_c.CStatements, ...],
    replacement_count: cython.longlong,
) -> None:
    """Log observed byte offsets when no proven POP replacement matched."""
    if not os.environ.get("INERTIA_DEBUG_GP_STACK_RESTORE"):
        return
    byte_offsets = tuple(
        (
            sorted(instruction_addrs_from_node_8616(statement)),
            tuple(
                (node.variable.base, node.variable.offset, node.variable.size)
                for node in builtins.iter(_iter_c_nodes_deep_8616(statement))
                if isinstance(node, structured_c.CVariable)
                and isinstance(node.variable, SimStackVariable)
            ),
        )
        for container in iter(containers)
        for statement in builtins.iter(tuple(container.statements))
        if isinstance(statement, (structured_c.CAssignment, structured_c.CReturn))
        and fact.restore_instruction_addr in instruction_addrs_from_node_8616(statement)
    )
    pass_times = os.environ.get("INERTIA_DEBUG_PASS_TIMES")
    if pass_times:
        with open(pass_times, "a") as _gnr_f:
            _gnr_f.write(
                f"[pass] GPR-no-replace restore={fact.restore_instruction_addr or 0:#x} count={replacement_count} "
                f"expected={fact.stack_offsets!r} observed={byte_offsets!r}\n")
            for container in iter(containers):
                for statement in tuple(container.statements)[:60]:
                    _offset_hits = tuple(
                        (node.variable.base, node.variable.offset, node.variable.size)
                        for node in builtins.iter(_iter_c_nodes_deep_8616(statement))
                        if isinstance(node, structured_c.CVariable)
                        and isinstance(node.variable, SimStackVariable)
                        and cast(tuple[int, ...], fact.stack_offsets)[0] in (node.variable.offset,
                                                      node.variable.offset - 1))
                    if _offset_hits:
                        _gnr_f.write(f"[pass] GPR-offset-hit stmt={type(statement).__name__} addrs={tuple(sorted(instruction_addrs_from_node_8616(statement)))[:4]} vars={_offset_hits}\n")
                    _gnr_f.write(
                        "[pass] GPR-tree {} addrs={} tags={}\n".format(type(statement).__name__,
                           tuple(sorted(instruction_addrs_from_node_8616(statement)))[:6],
                           tuple(sorted((statement.tags or {}).keys()))[:6]
                           if isinstance(getattr(statement, "tags", None), dict) else None))
    logging.getLogger(__name__).warning(
        "[gp-stack-restore-refusal] restore=%#x replacement_count=%d",
        fact.restore_instruction_addr,
        replacement_count,
    )


@cython.dataclasses.dataclass()
class _GpRestoreReplacer8616:
    """Replace the syntax projection only inside the proven POP owner."""

    fact: SegmentStackRestoreFact8616
    codegen: object
    snapshot: structured_c.CVariable
    replacement_count: cython.longlong = 0

    @cython.ccall
    def replace_restore(self, node: object) -> object:
        """Return the snapshot copy for matching nodes, else the node."""
        node_tags: object
        # Dynamic angr C-AST boundary: tags are the durable typed identity
        # carried through later structured-tree cloning and simplification.
        node_tags = getattr(node, "tags", None)
        restore_identity = (
            self.fact.saved_instruction_addr,
            self.fact.restore_instruction_addr,
            self.fact.restore_register,
        )
        if (
            isinstance(node, structured_c.CVariable)
            and isinstance(node_tags, dict)
            and operator.eq(node_tags.get("inertia_x86_16_gp_stack_restore"), restore_identity)
        ):
            self.replacement_count += 1
            return node
        if not matches_gp_restore_stack_bytes_8616(self.codegen, node, self.fact):
            return node
        self.replacement_count += 1
        replacement = copy.copy(self.snapshot)
        replacement.tags = {
            **(dict(node_tags) if isinstance(node_tags, dict) else {}),
            "ins_addr": self.fact.restore_instruction_addr,
            "inertia_x86_16_gp_stack_restore": restore_identity,
        }
        return replacement


@cython.ccall
def _snapshot_save_assignment_8616(
    fact: SegmentStackRestoreFact8616,
    snapshot: structured_c.CVariable,
    source: object,
    *,
    codegen: object,
) -> structured_c.CAssignment:
    """Build the tagged save assignment inserted at the insertion point."""
    return structured_c.CAssignment(
        copy.copy(snapshot),
        source,
        codegen=codegen,
        tags={
            "ins_addr": fact.saved_instruction_addr,
            "inertia_x86_16_gp_stack_save": (
                fact.saved_instruction_addr,
                fact.restore_instruction_addr,
                fact.restore_register,
            ),
        },
    )


def _anchor_save_following_statements_8616(
    target: structured_c.CStatements,
    index: cython.longlong,
    fact: SegmentStackRestoreFact8616,
) -> None:
    """Tag later statements whose addresses fall inside the save window."""
    saved_instruction_addr: object
    statement_tags: object
    statement: object
    saved_instruction_addr = fact.saved_instruction_addr
    if saved_instruction_addr is None:
        return
    anchor_identity = (
        saved_instruction_addr,
        fact.restore_instruction_addr,
        fact.restore_register,
    )
    for statement in target.statements[index:]:
        addresses = instruction_addrs_from_node_8616(statement)
        if not any(
            saved_instruction_addr < address < fact.restore_instruction_addr
            for address in iter(addresses)
        ):
            continue
        statement_tags = getattr(statement, "tags", None)
        statement.tags = {
            **(dict(statement_tags) if isinstance(statement_tags, dict) else {}),
            _GP_STACK_SAVE_ANCHOR_TAG_8616: anchor_identity,
        }


def _log_restore_placement_8616(
    fact: SegmentStackRestoreFact8616,
    target: structured_c.CStatements,
    index: cython.longlong,
) -> None:
    """Log the chosen insertion index when debug output is enabled."""
    if not os.environ.get("INERTIA_DEBUG_GP_STACK_RESTORE"):
        return
    logging.getLogger(__name__).warning(
        "[gp-stack-restore-placement] save=%#x restore=%#x index=%d statements=%r",
        fact.saved_instruction_addr,
        fact.restore_instruction_addr,
        index,
        tuple(
            (
                type(statement).__name__,
                tuple(sorted(instruction_addrs_from_node_8616(statement))),
            )
            for statement in iter(target.statements)
        ),
    )


def _replace_restore_leaves(
    containers: tuple[structured_c.CStatements, ...],
    fact: SegmentStackRestoreFact8616,
    replacer: _GpRestoreReplacer8616,
) -> None:
    """Visit only leaves with direct ownership of the restore instruction."""
    for container in containers:
        for statement in tuple(container.statements):
            # Compound statements aggregate descendant tags, not ownership.
            # Their leaf statements are visited through their own containers.
            if not isinstance(statement, (
                structured_c.CAssignment, structured_c.CReturn,
                structured_c.CFunctionCall, structured_c.CExpressionStatement,
            )):
                continue
            if fact.restore_instruction_addr not in instruction_addrs_from_node_8616(statement):
                continue
            _replace_c_children_8616(statement, replacer.replace_restore)


@cython.ccall
def _materialize_fact_8616(
    fact: SegmentStackRestoreFact8616,
    containers: tuple[structured_c.CStatements, ...],
    *,
    codegen: object,
    project: _Project8616,
    function_addr: cython.longlong,
) -> cython.bint:
    """Materialize one wide stack snapshot and consume its POP recomposition."""
    cfunc: object
    insertion: object
    source: object
    if fact.saved_instruction_addr is None or fact.saved_register is None:
        return False
    insertion = _snapshot_insertion_point_8616(
        containers,
        fact.saved_instruction_addr,
        fact.restore_instruction_addr,
        fact.restore_register,
    )
    if fact.constant_value is not None:
        source = structured_c.CConstant(fact.constant_value, SimTypeShort(False).with_arch(project.arch), codegen=codegen)
    else:
        source = runtime_gp_state_expr_8616(fact.saved_register, codegen=codegen, function_addr=function_addr)
    if insertion is None or source is None:
        _log_restore_refusal_8616(fact, insertion, source, containers)
        return False
    snapshot = _snapshot_variable_8616(
        fact,
        containers,
        codegen=codegen,
        project=project,
        function_addr=function_addr,
    )
    shifted = adjusted_restore(codegen, fact, containers, function_addr)
    if shifted is not None:
        save = _snapshot_save_assignment_8616(fact, snapshot, source, codegen=codegen)
        shifted.publish(save, snapshot)
        cfunc = cast(_CFunction8616, cast(_CodegenBoundary8616, codegen).cfunc)
        cfunc.unified_local_vars[snapshot.variable] = {(snapshot, snapshot.type)}
        cfunc.variables_in_use[snapshot.variable] = snapshot
        return True
    replacer = _GpRestoreReplacer8616(fact=fact, codegen=codegen, snapshot=snapshot)

    _replace_restore_leaves(containers, fact, replacer)
    if replacer.replacement_count < 1:
        cfunc = cast(_CFunction8616, cast(_CodegenBoundary8616, codegen).cfunc)
        if isinstance(cfunc.statements, structured_c.CStatements) and publish_terminal_restore(
            codegen, cfunc.statements, containers, fact,
            _snapshot_save_assignment_8616(fact, snapshot, source, codegen=codegen),
            snapshot, function_addr,
        ):
            cfunc.unified_local_vars[snapshot.variable] = {(snapshot, snapshot.type)}
            cfunc.variables_in_use[snapshot.variable] = snapshot
            return True
        _log_no_replacement_refusal_8616(fact, containers, replacer.replacement_count)
        return False
    target, index = insertion
    assignment = _snapshot_save_assignment_8616(fact, snapshot, source, codegen=codegen)
    _anchor_save_following_statements_8616(target, index, fact)
    _log_restore_placement_8616(fact, target, index)
    target.statements.insert(index, assignment)
    # A refused restore must not replace declarations for existing stack locals.
    cfunc = cast(_CodegenBoundary8616, codegen).cfunc
    if cfunc is not None:
        cfunc.unified_local_vars[snapshot.variable] = {(snapshot, snapshot.type)}
        cfunc.variables_in_use[snapshot.variable] = snapshot
    return True


@cython.ccall
def _restore_reload_is_dead_8616(
    codegen: object, containers: tuple[structured_c.CStatements, ...], fact: SegmentStackRestoreFact8616,
) -> cython.bint:
    """Accept only a complete saved range whose only uses are direct writes.

    A missing tree or a surviving POP with different storage is not evidence
    of elimination. Visit RHS edges independently even for shared C nodes.
    """
    wanted = frozenset(cast(tuple[int, ...], fact.stack_offsets))
    written: set[int] = set()
    seen: set[int] = set()
    pending: list[structured_c.CConstruct] = list(containers)
    while pending:
        node = pending.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, structured_c.CAssignment) and isinstance(node.lhs, structured_c.CVariable):
            if fact.restore_instruction_addr in instruction_addrs_from_node_8616(node):
                return False
            overlap = _saved_byte_overlap_8616(codegen, node.lhs, wanted)
            if overlap:
                if fact.saved_instruction_addr not in instruction_addrs_from_node_8616(node):
                    return False
                written.update(overlap)
            pending.append(node.rhs)
        elif isinstance(node, structured_c.CVariable):
            if _saved_byte_overlap_8616(codegen, node, wanted):
                return False
        else:
            pending.extend(iter_c_direct_children_8616(node))
    return bool(wanted) and written == wanted


def _saved_byte_overlap_8616(
    codegen: object, node: structured_c.CVariable, wanted: frozenset[int],
) -> frozenset[int]:
    """Compare native and projected stack locals in entry-SP coordinates."""
    offset = _entry_sp_byte_offset_8616(codegen, node)
    if offset is None:
        return frozenset()
    return wanted.intersection(range(offset, offset + node.variable.size))


def _already_satisfied(
    codegen: object, containers: tuple[structured_c.CStatements, ...],
    fact: SegmentStackRestoreFact8616, address: int,
) -> bool:
    """Recognize an explicit or consumed reload or a proved redundant save/restore pair."""
    return (
        has_materialized_gp_stack_bytes_8616(codegen, containers, fact)
        or has_materialized_gp_local_reload_8616(codegen, containers, fact)
        or has_consumed_gp_local_reload_8616(codegen, containers, fact)
        or has_materialized_gp_local_return_8616(codegen, containers, fact)
        or _restore_reload_is_dead_8616(codegen, containers, fact)
        or unchanged_restore(codegen, containers, fact, address)
    )


def materialize_gp_stack_restores_8616(codegen: object) -> cython.bint:
    """Materialize every Alias-proven 16-bit GP stack restoration fact."""
    cfunc: object
    project: object
    fact: object
    boundary = cast(_CodegenBoundary8616, codegen)
    empty = GPStackRestoreLoweringStats8616(0, 0, 0, 0, 0)
    try:
        artifact = boundary._inertia_stack_register_restore_artifact_8616
    except AttributeError:
        boundary._inertia_gp_stack_restore_lowering_stats_8616 = empty
        return False
    cfunc = boundary.cfunc
    project = boundary.project
    if (
        not isinstance(artifact, SegmentStackRestoreArtifact8616)
        or cfunc is None
        or project is None
    ):
        boundary._inertia_gp_stack_restore_lowering_stats_8616 = empty
        return False
    facts = tuple(
        fact
        for fact in iter(artifact.facts)
        if fact.verdict is SegmentStackRestoreVerdict8616.PROVEN
    )
    containers = _statement_containers_8616(cfunc.statements)
    live_assignments = tuple(
        statement
        for container in iter(containers)
        for statement in iter(container.statements)
        if isinstance(statement, structured_c.CAssignment)
        and isinstance(statement.tags, dict)
        and isinstance(statement.tags.get("inertia_x86_16_gp_stack_save"), tuple)
    )
    completed_pairs = {
        statement.tags["inertia_x86_16_gp_stack_save"]
        for statement in iter(live_assignments)
    }
    snapshots = [
        statement.lhs
        for statement in iter(live_assignments)
        if isinstance(statement.lhs, structured_c.CVariable)
    ]
    newly_materialized = 0
    for fact in facts:
        assert fact.saved_instruction_addr is not None
        key = (
            fact.saved_instruction_addr,
            fact.restore_instruction_addr,
            fact.restore_register,
        )
        if key in completed_pairs:
            continue
        constant_publication = publish_constant_gp_restore_8616(codegen, containers, fact, cfunc.addr)
        if constant_publication is not ConstantRestorePublication8616.REFUSED:
            completed_pairs.add(key)
            newly_materialized += constant_publication is ConstantRestorePublication8616.INSERTED
            continue
        if _already_satisfied(codegen, containers, fact, cfunc.addr) or embedded_reload(codegen, containers, fact):
            completed_pairs.add(key)
            continue
        if _materialize_fact_8616(
            fact,
            containers,
            codegen=codegen,
            project=project,
            function_addr=cfunc.addr,
        ):
            snapshot_offset = min(cast(tuple[int, ...], fact.stack_offsets))
            snapshots.extend(
                node
                for container in iter(containers)
                for statement in iter(container.statements)
                if isinstance(statement, structured_c.CAssignment)
                and isinstance(statement.tags, dict)
                and operator.eq(statement.tags.get("inertia_x86_16_gp_stack_save"), (
                    fact.saved_instruction_addr,
                    fact.restore_instruction_addr,
                    fact.restore_register,
                ))
                for node in iter((statement.lhs,))
                if isinstance(node, structured_c.CVariable)
                and isinstance(node.variable, SimStackVariable)
                and operator.eq(node.variable.offset, snapshot_offset)
            )
            completed_pairs.add(key)
            newly_materialized += 1
    materialized = sum(
        fact.saved_instruction_addr is not None
        and (
            fact.saved_instruction_addr,
            fact.restore_instruction_addr,
            fact.restore_register,
        )
        in completed_pairs
        for fact in iter(facts)
    )
    boundary._inertia_gp_stack_restore_materialized_pairs_8616 = frozenset(completed_pairs)
    boundary._inertia_gp_stack_restore_snapshots_8616 = tuple(
        {id(snapshot): snapshot for snapshot in iter(snapshots)}.values()
    )
    stats = GPStackRestoreLoweringStats8616(
        raw_fact_count=len(facts),
        normalized_fact_count=len(facts),
        classified_fact_count=len(facts),
        materialized_count=materialized,
        failure_count=len(facts) - materialized,
    )
    boundary._inertia_gp_stack_restore_lowering_stats_8616 = stats
    if os.environ.get("INERTIA_DEBUG_GP_STACK_RESTORE"):
        logging.getLogger(__name__).warning(
            "[gp-stack-restore-lowering] function=%#x stats=%s root=%#x containers=%d live_assignments=%d newly_materialized=%d",
            cfunc.addr,
            stats,
            id(cfunc.statements),
            len(containers),
            len(live_assignments),
            newly_materialized,
        )
    if facts and materialized == 0:
        raise PipelineHardError(
            "GP stack-restore facts were classified but none materialized",
            layer="stack_lowering",
            function_addr=cfunc.addr,
            details={
                "restore_obligations": tuple(
                    (fact.restore_instruction_addr, fact.restore_register, fact.stack_offsets) for fact in iter(facts)
                ),
                "raw_fact_count": stats.raw_fact_count,
                "normalized_fact_count": stats.normalized_fact_count,
                "classified_fact_count": stats.classified_fact_count,
                "materialized_count": stats.materialized_count,
                "failure_count": stats.failure_count,
            },
        )
    return newly_materialized > 0
