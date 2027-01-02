"""Layer: IR.
Responsibility: project verified nested near returns onto exact caller CALL rows.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    DirectCallTargetResolver8616,
    decoded_callsite_index_for_boundary_8616,
)

from .entry_domain_call_preservation import EntryDomainCallPreservation8616, _premise_target_resolver_8616
from .real16_boot_return import _single_return
from .real16_invocation_domain import Real16CallChainLink8616, Real16InvocationDomain8616

if TYPE_CHECKING:
    from inertia.frontend.x86_16.frontend_function_boundary import ExactFunctionRangeBoundary8616

    from .core import IRFunctionArtifact


def _owns_return(
    scope: Real16InvocationDomain8616, artifact: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616,
) -> bool:
    """Require the entire native caller return, never a prefix at a sibling."""
    link = scope.chain
    return (type(link) is Real16CallChainLink8616 and link.callee_artifact is artifact
            and link.callee_boundary is boundary and boundary.project is scope.project
            and _single_return(artifact) == scope.callsite_addr)


def guarded_return_current_8616(
    record: EntryDomainCallPreservation8616, scope: Real16InvocationDomain8616 | None,
) -> bool:
    """Revalidate the same live scope, instruction, decoded destination and saved IP."""
    evidence = record.guarded_return
    entry = record.entry
    if scope is None or scope is not record.invocation_scope or evidence is None or entry is None:
        return False
    if not _owns_return(scope, record.artifact, record.boundary):
        return False
    site = evidence.callsite_addr
    target = evidence.target_addr
    return (
        record.failure is None and record.callee is None and record.helper_evidence is None
        and record.raw_fact_count == record.normalized_fact_count == record.classified_fact_count == 1
        and record.materialized_count == 1 and record.failure_count == 0
        and record.binding is None and record.selector_binding is None
        and record.callsite_addr == site == record.instruction.addr == entry.callsite_addr
        and record.instruction.op == "CALL" and record.target_addr == target == entry.target_addr
        and evidence.caller_addr == record.artifact.function_addr == entry.caller_start
        and any(block is record.block for block in record.artifact.blocks)
        and any(row is record.instruction for row in record.block.instrs)
        and any(row is entry for row in record.index.for_target(target))
        and entry.bound_near_coordinates(record.boundary) == (site + 3, target)
        and (evidence.selector << 4) + evidence.return_ip == site + 3
        and scope.guarded_call_returns_8616(target, (site,)) == (evidence,)
    )


def guarded_call_records_8616(
    scope: Real16InvocationDomain8616, artifact: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616,
) -> tuple[EntryDomainCallPreservation8616, ...]:
    """Bind the guarded group atomically. Only CS survives this projection."""
    if not _owns_return(scope, artifact, boundary) or not scope.complete:
        return ()
    index = decoded_callsite_index_for_boundary_8616(
        scope.project, boundary, direct_target_resolver=cast(DirectCallTargetResolver8616, _premise_target_resolver_8616(scope.project)),
    ).index
    records: list[EntryDomainCallPreservation8616] = []
    for evidence in scope.guarded_returns:
        site, target = evidence.callsite_addr, evidence.target_addr
        calls = [(block, instr) for block in artifact.blocks for instr in block.instrs
                 if instr.addr == site and instr.op == "CALL"]
        edges = [row for row in index.for_target(target)
                 if row.caller_start == boundary.addr and row.callsite_addr == site and not row.is_far]
        if len(calls) != 1 or len(edges) != 1:
            return ()
        block, instruction = calls[0]
        record = EntryDomainCallPreservation8616(
            artifact, boundary, block, instruction, index, edges[0], None, None,
            site, target, None, 1, 1, 1, 1, 0, invocation_scope=scope, guarded_return=evidence,
        )
        if not guarded_return_current_8616(record, scope):
            return ()
        records.append(record)
    return tuple(records)
