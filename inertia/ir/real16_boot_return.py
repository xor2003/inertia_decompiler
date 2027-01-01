"""Layer: IR.
Responsibility: Bind nested native returns to the observed DOS boot prefix.
"""
from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable, Container
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, cast

from inertia.frontend.real16_kvikdos_startup import startup_policy
from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    DirectCallTargetResolver8616,
    decoded_callsite_index_for_boundary_8616,
)
from inertia.frontend.x86_16.frontend_function_boundary import ExactFunctionRangeBoundary8616
from inertia.semantics.direct_near_call_target_binding import (
    DirectNearCallTargetBinding8616,
    _construct_direct_near_call_target_binding_from_decoded_8616,
    _consume_direct_near_call_target_binding_from_decoded_8616,
)

from . import entry_domain_call_preservation as owner
from .core import IRBlock, IRFunctionArtifact, IRInstr
from .real16_boot_entry_link import RawBootEntrySurface8616
from .real16_declared_interrupt8616 import interrupt_call_vector_8616
from .real16_invocation_domain import (
    Real16CallChainLink8616,
    Real16CallInvocation8616,
    Real16InvocationDomain8616,
    Real16InvocationFailure8616,
    Real16InvocationKind8616,
    _block_dominates_8616,
    _census_deadline_8616,
    _DeclaredCallChainConstruction8616,
    _DeclaredInvocationConstruction8616,
    _derive_invocation_domain_8616,
    _domain_from_derivation_8616,
    _enrolled_verdict_current_8616,
    _invocation_boot_evidence_8616,
    _invocation_use_bound_8616,
    _RawBootChildConstruction8616,
    _retain_accepted_chain_parent_replay_8616,
    prove_fresh_real16_chained_invocation_domain_8616,
    real16_native_census_import_8616,
)

if TYPE_CHECKING:
    from .entry_domain_call_preservation import EntryDomainCallPreservation8616, Real16InvocationSource8616
    from .segment_call_preservation import SegmentCallPreservationResult8616
    from .segment_effect_closure import SegmentEffectClosureResult8616


def _consumed_interrupt_sites(scope: Real16InvocationDomain8616) -> set[int]:
    """Identify lifted interrupts already covered by the proven return census.

    Their bytes belong to the retained callee boundary. They consume a
    service receipt instead of introducing another native callee surface.
    """
    chain = scope.chain
    if not isinstance(chain, Real16CallChainLink8616) or not scope.service_consumptions:
        return set()
    sites = {receipt.callsite_addr for receipt in scope.service_consumptions}
    blocks = chain.callee_artifact.blocks
    return {
        row.addr for block in blocks if block.addr in cast(Container[int], scope.path_block_addrs)
        for row in block.instrs if row.op == "CALL" and type(row.addr) is int
        and row.addr in sites and interrupt_call_vector_8616(row) is not None
    }


def _returns_recheckable(records: tuple[EntryDomainCallPreservation8616, ...]) -> bool:
    """Permit sharing only when native boundary checks cover every earlier return.

    Segment summaries and probe templates have their own live evidence.
    They still require a fresh replay. Nested returns must have the actual
    entry records on the scope that the invocation verifier walks.
    """
    pending = list(records)
    seen: set[int] = set()
    while pending:
        record = pending.pop()
        if id(record) in seen:
            continue
        seen.add(id(record))
        if type(record) is not owner.EntryDomainCallPreservation8616 or record.failure is not None:
            return False
        callee = record.callee
        if callee is None or callee.state.call_preservations or callee.state.probe_call_retentions:
            return False
        if not callee.callsite_addrs:
            continue
        scope = callee.state.invocation_scope
        if not isinstance(scope, Real16InvocationDomain8616):
            return False
        nested = scope.entry_call_preservations
        if type(nested) is not tuple or not all(type(row) is owner.EntryDomainCallPreservation8616 for row in nested):
            return False
        verified = cast("tuple[EntryDomainCallPreservation8616, ...]", nested)
        native_sites = {row.callsite_addr for row in verified}
        service_sites = _consumed_interrupt_sites(scope)
        if native_sites & service_sites or set(callee.state.return_call_retentions) != native_sites | service_sites:
            return False
        pending.extend(verified)
    return True


@dataclass(frozen=True)
class RawBootCallRequest8616:
    """Inputs to construct a caller domain after the binder reads the native CALL."""

    source: Real16InvocationSource8616
    callsite_addr: int
    prior: tuple[EntryDomainCallPreservation8616, ...]

    def construct(
        self, project: object, block: IRBlock, surface: RawBootEntrySurface8616, target: int,
    ) -> Real16CallInvocation8616 | None:
        """Admit the fresh derivation inside this binding only. Later consumers still replay."""
        source, site = self.source, self.callsite_addr
        if type(surface) is not RawBootEntrySurface8616 or type(self.prior) is not tuple:
            return None
        if source.declared_services or owner.direct_evidence_deadline_expired_8616(project):
            return None
        derived = _derive_invocation_domain_8616(
            project, None, site, source.boot, source.boot_recompute, (),
            chain=surface, entry_call_preservations=self.prior,
        )
        premise = _domain_from_derivation_8616(
            project, None, site, source.boot, source.boot_recompute, (), self.prior, (),
            Real16InvocationKind8616.RAW_BOOT_ENTRY_PATH, surface, derived,
        )
        if not premise._complete_with_fresh_derivation_8616(derived):
            return None
        if not _invocation_use_bound_8616(
            premise, project=project, block=block, callsite_addr=site, target_addr=target,
        ):
            return None
        if _returns_recheckable(self.prior):
            _retain_accepted_chain_parent_replay_8616(premise, derived)
        return Real16CallInvocation8616(premise, site, target, project, block)


def _descend(
    project: object, parent: Real16InvocationDomain8616 | RawBootCallRequest8616, body: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616, resolver: DirectCallTargetResolver8616,
) -> Real16CallChainLink8616 | None:
    """Match a single native CALL, its indexed target and its authenticated parent state."""
    site = parent.callsite_addr
    pairs = [(block, row) for block in body.blocks for row in block.instrs
             if row.addr == site and row.op == "CALL"]
    if len(pairs) != 1 or owner.direct_evidence_deadline_expired_8616(project):
        return None
    index = decoded_callsite_index_for_boundary_8616(project, boundary, direct_target_resolver=resolver).index
    if index is None:
        return None
    decoded = owner._decoded_entry_for_callsite_8616(
        index, boundary, owner._decoded_instruction_map_8616(boundary), site, resolver,
    )
    if decoded is None or decoded.caller_start != body.function_addr:
        return None
    block, instruction = pairs[0]
    if isinstance(parent, RawBootCallRequest8616):
        surface = RawBootEntrySurface8616(body, boundary)
        request = parent
        proof = _construct_direct_near_call_target_binding_from_decoded_8616(
            project, block=block, instruction=instruction, decoded=decoded,
            factory=lambda: request.construct(project, block, surface, decoded.target_addr),
        )
        if proof.invocation is None:
            return None
        parent = proof.invocation.premise
    else:
        proof = _consume_direct_near_call_target_binding_from_decoded_8616(
            project, block=block, instruction=instruction, decoded=decoded, invocation=parent,
            consumer=lambda candidate: candidate.complete,
        )
    if proof.failure is not None or owner.direct_evidence_deadline_expired_8616(project):
        return None
    bounds = owner._scoped_callee_boundary_8616(project, decoded.target_addr, decoded, caller_scope=parent)
    if bounds is None or owner.direct_evidence_deadline_expired_8616(project):
        return None
    callee = real16_native_census_import_8616(project, bounds)
    if callee is None:
        return None
    return Real16CallChainLink8616(
        parent, index, decoded, body, boundary, parent.callsite_call_state, callee, bounds, entry_binding=proof,
    )


def _derive(
    project: object, link: Real16CallChainLink8616, target: int,
    records: tuple[EntryDomainCallPreservation8616, ...],
    proofs: tuple[SegmentCallPreservationResult8616, ...] = (),
) -> Real16InvocationDomain8616 | None:
    """Retain the original launch and proof budget for every prefix."""
    if owner.direct_evidence_deadline_expired_8616(project):
        return None
    parent = link.parent
    return prove_fresh_real16_chained_invocation_domain_8616(
        project, None, target, boot=parent.boot, boot_recompute=parent.boot_recompute,
        chain=link, declared_services=parent.declared_services, entry_call_preservations=records, call_preservations=proofs,
    )


def _single_return(body: IRFunctionArtifact) -> int | None:
    """Require a unique near return before requesting its reachability proof."""
    sites = [row.addr for block in body.blocks for row in block.instrs if row.op == "RET"]
    return sites[0] if len(sites) == 1 and type(sites[0]) is int else None


def _record(
    project: object, link: Real16CallChainLink8616, terminal: Real16InvocationDomain8616,
    resolver: DirectCallTargetResolver8616,
) -> EntryDomainCallPreservation8616 | None:
    """Consume a scoped return only at its own native caller row."""
    if owner.direct_evidence_deadline_expired_8616(project):
        return None
    collected = owner.collect_entry_domain_call_preservations_8616(
        project, link.callsite_artifact, link.callsite_boundary, direct_target_resolver=resolver,
        selected_callsites=frozenset((link.callsite.callsite_addr,)), return_domain=terminal,
    )
    rows = cast("tuple[EntryDomainCallPreservation8616, ...]", collected)
    return rows[0] if len(rows) == 1 and rows[0].failure is None else None


def _child_record(
    project: object, link: Real16CallChainLink8616, site: int,
    resolver: DirectCallTargetResolver8616, records: tuple[EntryDomainCallPreservation8616, ...],
) -> EntryDomainCallPreservation8616 | None:
    """Prefer a verified helper certificate for a decoded indirect continuation before trying RET exits."""
    request = _child_request(project, link, site, resolver, records)
    if request is None:
        return None
    if request.callee_boundary.near_return_continuations is not None:
        collected = owner.collect_entry_domain_call_preservations_8616(
            project, link.callee_artifact, link.callee_boundary, direct_target_resolver=resolver,
            selected_callsites=frozenset((site,)),
        )
        rows = cast("tuple[EntryDomainCallPreservation8616, ...]", collected)
        if len(rows) == 1 and rows[0].failure is None and rows[0].helper_evidence is not None:
            return rows[0]
    candidates = _child_return_sites(request.callee_artifact)
    return _prove_child_exit(project, candidates, request, resolver)


def boot_helper_scope_8616(
    project: object, link: Real16CallChainLink8616, proof: EntryDomainCallPreservation8616,
    records: object,
) -> Real16InvocationDomain8616 | None:
    """Rebuild a helper entry from its exact boot caller before consuming any native effects."""
    from functools import partial

    from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616

    from .real16_invocation_domain import _construct_declared_chained_invocation_domain_8616

    if type(records) is not tuple or any(type(record) is not owner.EntryDomainCallPreservation8616 for record in records):
        return None
    if proof.entry is None or proof.artifact is not link.callee_artifact or proof.boundary is not link.callee_boundary:
        return None
    resolver = partial(resolve_direct_call_target_from_instruction_8616, project)
    checked = cast("tuple[EntryDomainCallPreservation8616, ...]", records)
    request = _child_request(project, link, proof.entry.callsite_addr, resolver,
                             tuple(record for record in checked if record is not proof))
    if request is None or request.callsite != proof.entry or request.block is not proof.block:
        return None
    result = _construct_declared_chained_invocation_domain_8616(request)
    if not isinstance(result, tuple) or len(result) != 2:
        return None
    return result[1] if type(result[1]) is Real16InvocationDomain8616 else None


def _child_request(
    project: object, link: Real16CallChainLink8616, site: int,
    resolver: DirectCallTargetResolver8616, records: tuple[EntryDomainCallPreservation8616, ...],
) -> _DeclaredCallChainConstruction8616 | None:
    """Construct the caller prefix only after the child binding checked its native bytes."""
    body, boundary = link.callee_artifact, link.callee_boundary
    pairs = [(b, i) for b in body.blocks for i in b.instrs
             if i.addr == site and i.op == "CALL"]
    if len(pairs) != 1:
        return None
    block, instruction = pairs[0]
    index = decoded_callsite_index_for_boundary_8616(project, boundary, direct_target_resolver=resolver).index
    if index is None:
        return None
    row = owner._decoded_entry_for_callsite_8616(
        index, boundary, owner._decoded_instruction_map_8616(boundary), site, resolver,
    )
    if row is None:
        return None
    bounds = owner._scoped_callee_boundary_8616(project, row.target_addr, row)
    if bounds is None:
        return None
    raw = real16_native_census_import_8616(project, bounds)
    if raw is None:
        return None
    if link.parent.kind is Real16InvocationKind8616.RAW_BOOT_ENTRY_PATH:
        caller = _RawBootChildConstruction8616(
            project, link, site, link.parent.boot, link.parent.boot_recompute,
            entry_call_preservations=cast(tuple[object, ...], records),
            declared_services=link.parent.declared_services, required_scope=link.parent,
        )
    else:
        scope = _derive(project, link, body.function_addr, records)
        if scope is None:
            return None
        caller = _DeclaredInvocationConstruction8616(
            project, link, site, scope.boot, scope.boot_recompute,
            entry_call_preservations=cast(tuple[object, ...], scope.entry_call_preservations),
            declared_services=scope.declared_services, required_scope=scope,
        )

    def bind(factory: Callable[[], Real16CallInvocation8616 | None]) -> DirectNearCallTargetBinding8616:
        """Run the native binding before the single-use caller factory."""
        return _construct_direct_near_call_target_binding_from_decoded_8616(
            project, block=block, instruction=instruction, decoded=row, factory=factory,
        )

    return _DeclaredCallChainConstruction8616(
        caller, index, row, block, raw, bounds, bind,
    )


def _child_return_sites(body: IRFunctionArtifact) -> tuple[int, ...]:
    """Schedule native exits by CFG distance, without treating proximity as evidence."""
    blocks = {block.addr: block for block in body.blocks}
    pending = deque([body.function_addr])
    seen: set[int] = set()
    sites: list[int] = []
    while pending:
        address = pending.popleft()
        if address in seen or address not in blocks:
            continue
        seen.add(address)
        block = blocks[address]
        sites.extend(row.addr for row in block.instrs if row.op == "RET" and type(row.addr) is int)
        pending.extend(block.successor_addrs)
    return tuple(sites)


def _prove_child_exit(
    project: object, candidates: tuple[int, ...], request: _DeclaredCallChainConstruction8616,
    resolver: DirectCallTargetResolver8616,
) -> EntryDomainCallPreservation8616 | None:
    """Require the native return projection to prove exactly one live exit in the full body."""
    for target in candidates:
        if owner.direct_evidence_deadline_expired_8616(project):
            break
        record = _consume_child_return(project, target, request, resolver, multiple=len(candidates) > 1)
        if record is not None:
            return record
    return None


def _consume_child_return(
    project: object, target: int, request: _DeclaredCallChainConstruction8616,
    resolver: DirectCallTargetResolver8616, *, multiple: bool,
) -> EntryDomainCallPreservation8616 | None:
    """Admit the child only with the newly constructed chain and its complete return proof."""
    if owner.direct_evidence_deadline_expired_8616(project):
        return None
    scope = request.caller
    derived = _derive_invocation_domain_8616(
        project, None, target, scope.boot, scope.boot_recompute, (),
        declared_services=scope.declared_services, construction=request,
    )
    child = derived.constructed_chain
    if child is None or child.entry_binding is None:
        return None
    terminal = _domain_from_derivation_8616(
        project, None, target, scope.boot, scope.boot_recompute, (), (), scope.declared_services,
        Real16InvocationKind8616.CALL_CHAINED, child, derived,
    )
    if not terminal._complete_with_fresh_derivation_8616(derived):
        return None
    if multiple:
        from .scoped_return_reachability import ScopedNativeReturnView8616

        view = ScopedNativeReturnView8616.from_return_domain(child.callee_artifact, child.callee_boundary, terminal)
        if view.cfg_projection_for(terminal) is None:
            return None
    return _record(project, child, terminal, resolver)


def _return_suffix(
    body: IRFunctionArtifact, target: int,
) -> tuple[int, ...]:
    """Visit dominating call blocks in entry order. The census still proves each invocation."""
    blocks = {block.addr: block for block in body.blocks}
    ends = [block for block in blocks.values() if any(row.addr == target for row in block.instrs)]
    if len(ends) != 1:
        return ()
    # Every path to a later dominator visits earlier ones first, even across joins.
    pending = [body.function_addr]
    seen: set[int] = set()
    calls: list[int] = []
    while pending:
        addr = pending.pop()
        if addr in seen or addr not in blocks:
            continue
        seen.add(addr)
        current = blocks[addr]
        # Interrupts also lift to CALL. Only the invocation census can discharge a service.
        sites = [
            row.addr for row in current.instrs
            if row.op == "CALL" and type(row.addr) is int and interrupt_call_vector_8616(row) is None
        ]
        if sites and _block_dominates_8616(body, current, ends[0]):
            calls.extend(sites)
        if current is ends[0]:
            return tuple(calls)
        pending.extend(current.successor_addrs)
    return ()


def independent_boot_child_records_8616(
    project: object, body: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616,
    site: int, resolver: DirectCallTargetResolver8616,
) -> tuple[EntryDomainCallPreservation8616, ...]:
    """Retain the independent collector's verdict without borrowing the pending loop premise."""
    collected = owner.collect_entry_domain_call_preservations_8616(
        project, body, boundary, direct_target_resolver=resolver,
        selected_callsites=frozenset((site,)), universal_only=True,
    )
    return cast("tuple[EntryDomainCallPreservation8616, ...]", collected)


def prove_nested_boot_prefix_8616(
    project: object, link: Real16CallChainLink8616, site: int, resolver: DirectCallTargetResolver8616,
) -> Real16InvocationDomain8616 | None:
    """Prove the input shared by all visits, including a loop's independently justified returns."""
    from .real16_invocation_domain import _callsite_block_8616, _dangerous_block_addrs_8616

    body = link.callee_artifact
    records: tuple[EntryDomainCallPreservation8616, ...] = ()
    for prior in _return_suffix(body, site):
        if prior == site:
            break
        record = _child_record(project, link, prior, resolver, records)
        if record is None:
            return None
        records += (record,)
    else:
        return None
    block = _callsite_block_8616(body, site)
    if isinstance(block, Real16InvocationFailure8616):
        return None
    ancestors = _dangerous_block_addrs_8616(body, block)
    if any(target in ancestors for target in block.successor_addrs):
        # Never use the pending prefix as its own premise. A syntactic cycle
        # requests evidence only. The census decides whether the edge is live.
        offered = independent_boot_child_records_8616(project, body, link.callee_boundary, site, resolver)
        if len(offered) == 1 and offered[0].failure is None:
            records += offered
    return _derive(project, link, site, records)


def _conditional_call_proofs(
    project: object, link: Real16CallChainLink8616, resolver: DirectCallTargetResolver8616,
    suffix: tuple[int, ...],
) -> tuple[SegmentCallPreservationResult8616, ...]:
    """Offer exact proofs for calls bypassed on some paths to the return.

    A branch-local call does not establish a mandatory prefix. Let the existing
    nested call solver bind its operand and the final census decide which proofs
    the feasible paths actually require.
    """
    body = link.callee_artifact
    pending = {
        row.addr for block in body.blocks for row in block.instrs
        if row.op == "CALL" and type(row.addr) is int and row.addr not in suffix
        and interrupt_call_vector_8616(row) is None
    }
    if not pending:
        return ()
    scope = _derive(project, link, body.function_addr, ())
    if scope is None:
        return ()
    resolution = owner._active_resolution_8616(project)
    if resolution is None:
        resolution = owner._CalleeResolution8616(
            resolver=resolver, deadline=owner._active_direct_evidence_deadline_8616(project),
        )
    result = owner._callee_closure_8616(
        project, body.function_addr, resolution, invocation_scope=scope, callsite=link.callsite,
    )
    closure, _failure = cast("tuple[SegmentEffectClosureResult8616 | None, object]", result)
    if closure is None:
        return ()
    return tuple(
        proof for proof in closure.state.call_preservations
        if proof.callsite_addr in pending and proof.failure is None
    )


def _pending_spill_return_8616(
    project: object, link: Real16CallChainLink8616,
) -> Real16InvocationDomain8616 | None:
    """Use a pending exit as a census request only, then reprove its scoped RET."""
    from inertia.frontend.x86_16.frontend_function_boundary import ConditionalReturnEdge8616

    boundary = link.callee_boundary
    edges = boundary.conditional_edges
    if len(edges) != 1 or type(edges[0]) is not ConditionalReturnEdge8616:
        return None
    edge = edges[0]
    if edge.callsite_addr != link.callsite.callsite_addr or link.parent.project is not project:
        return None
    terminal = _derive(project, link, edge.instruction_addr, ())
    if terminal is None or owner.direct_evidence_deadline_expired_8616(project):
        return None
    view = owner._indirect_callee_view_8616(project, link.callee_artifact, boundary, terminal)
    if view is None or not view.complete_for(terminal):
        return None
    return terminal


def prove_nested_boot_return_8616(
    project: object, link: Real16CallChainLink8616, resolver: DirectCallTargetResolver8616,
) -> Real16InvocationDomain8616 | None:
    """Prove each direct call in the return suffix, then independently prove the whole return."""
    body = link.callee_artifact
    target = _single_return(body)
    if target is None:
        return _pending_spill_return_8616(project, link)
    records: tuple[EntryDomainCallPreservation8616, ...] = ()
    suffix = _return_suffix(body, target)
    for site in suffix:
        record = _child_record(project, link, site, resolver, records)
        if record is None:
            return None
        records += (record,)
    # The ordinary census can prove that every branch-local call is
    # bypassed. Only seek additional evidence if that proof fails.
    terminal = _derive(project, link, target, records)
    if terminal is not None or owner.direct_evidence_deadline_expired_8616(project):
        return terminal
    proofs = _conditional_call_proofs(project, link, resolver, suffix)
    return _derive(project, link, target, records, proofs) if proofs else None


def _cyclic_return_callee_8616(
    project: object, boundary: ExactFunctionRangeBoundary8616, site: int,
    resolver: DirectCallTargetResolver8616,
) -> bool:
    """Return whether the closure owner already holds this CALL's callee in flight.

    The return record is collected last, through the callee's own effect
    closure. The closure owner refuses a callee that the active resolution
    already holds in flight as a cyclic revisit, before any retained closure
    or budget is consulted. Every holder adds one address and restores the
    prior set on exit, and the holder of this callee encloses the whole
    request, so that refusal cannot change while the return is proved: the
    record would be refused after the full cost of its proof. Only the
    cyclic refusal is predicted here; every other verdict still derives
    from the proof.
    """
    resolution = owner._active_resolution_8616(project)
    if resolution is None:
        return False
    index = decoded_callsite_index_for_boundary_8616(project, boundary, direct_target_resolver=resolver).index
    decoded = None if index is None else owner._decoded_entry_for_callsite_8616(
        index, boundary, owner._decoded_instruction_map_8616(boundary), site, resolver,
    )
    return decoded is not None and owner._callee_resolution_guard_failure_8616(
        project, resolution, decoded.target_addr,
    ) is owner.EntryDomainCallPreservationFailure8616.DEPENDENCY_UNPROVEN


@dataclass(frozen=True)
class BootReturnRecordKey8616:
    """Identities of one nested boot-return request inside one traversal.

    The project, invocation source, caller artifact and boundary, the call
    site and every prior record are pinned by identity, so equivalent input
    wrappers cannot recall another request's record. This key grants no
    proof and no cached verdict.
    """

    project_identity: int
    source_identity: int
    caller_identity: int
    boundary_identity: int
    callsite_addr: int
    prior_identities: tuple[int, ...]


@dataclass(frozen=True)
class _SettledBootReturnRecord8616:
    """One complete nested boot-return record with every object that proved it."""

    key: BootReturnRecordKey8616
    project: object
    source: Real16InvocationSource8616
    body: IRFunctionArtifact
    boundary: ExactFunctionRangeBoundary8616
    prior: tuple[EntryDomainCallPreservation8616, ...]
    record: EntryDomainCallPreservation8616


def _boot_return_record_key_8616(
    project: object, source: Real16InvocationSource8616, body: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616, site: int, prior: tuple[EntryDomainCallPreservation8616, ...],
) -> BootReturnRecordKey8616 | None:
    """Pin every input of one nested boot-return request by identity.

    A prior pool that is not a tuple cannot be pinned; such a request is
    neither recalled nor settled.
    """
    if type(prior) is not tuple:
        return None
    return BootReturnRecordKey8616(
        id(project), id(source), id(body), id(boundary), site, tuple(id(record) for record in prior),
    )


def _record_return_domain_8616(
    record: EntryDomainCallPreservation8616,
) -> Real16InvocationDomain8616 | None:
    """Return the proven return domain a complete record's callee closure was built under."""
    callee = record.callee
    if record.failure is not None or callee is None:
        return None
    scope = callee.state.invocation_scope
    return scope if type(scope) is Real16InvocationDomain8616 else None


def _settled_boot_return_record_8616(
    key: BootReturnRecordKey8616,
) -> _SettledBootReturnRecord8616 | None:
    """Recall the complete record this traversal already settled for the identical request.

    Inside one synchronous traversal the identical request proves the same
    return again. The recall is kept only while the proven return's live
    channels still authenticate: the ordinary currency rule of
    ``_enrolled_verdict_current_8616`` on the return domain (boot
    recompute and every linked boundary's bytes, the nested callees
    included) and the census deadline. A changed executable byte in any
    linked surface or an expired deadline withdraws the record, and the
    caller runs the ordinary proof, which refuses by its own gates. The
    recall performs no proof and charges no unit. It is no verdict: every
    consumer still authenticates the record at its own native row exactly
    as it authenticates a fresh one.
    """
    scope: object
    from .segment_call_preservation import segment_call_dependency_traversal_scope_8616

    with segment_call_dependency_traversal_scope_8616() as traversal:
        records = cast(
            dict[BootReturnRecordKey8616, _SettledBootReturnRecord8616], traversal.boot_return_records,
        )
        settled = records.get(key)
        if settled is None:
            return None
        scope = _record_return_domain_8616(settled.record)
        if (scope is None or time.monotonic() > _census_deadline_8616()
                or not _enrolled_verdict_current_8616(scope, True)):
            records.pop(key, None)
            return None
        return settled


def _settle_boot_return_record_8616(settled: _SettledBootReturnRecord8616) -> None:
    """Keep one complete nested boot-return record beside its key for this traversal only."""
    from .segment_call_preservation import segment_call_dependency_traversal_scope_8616

    with segment_call_dependency_traversal_scope_8616() as traversal:
        cast(
            dict[BootReturnRecordKey8616, _SettledBootReturnRecord8616], traversal.boot_return_records,
        )[settled.key] = settled


def boot_return_record_8616(
    project: object, source: Real16InvocationSource8616, body: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616, site: int, prior: tuple[EntryDomainCallPreservation8616, ...],
) -> EntryDomainCallPreservation8616 | None:
    """Attempt launch-bound service returns before falling back to ordinary prefix collection.

    A callee the active resolution holds in flight refuses before any proof
    (``_cyclic_return_callee_8616``). The complete record of an identical
    request already settled in this traversal is recalled while its return
    domain still authenticates (``_settled_boot_return_record_8616``).
    """
    if source.declared_services or owner.direct_evidence_deadline_expired_8616(project):
        return None
    boot = _invocation_boot_evidence_8616(source.boot)
    if isinstance(boot, Real16InvocationFailure8616) or boot.entry_linear != body.function_addr:
        return None
    if startup_policy(boot.environment) is None:
        return None
    resolver = cast(DirectCallTargetResolver8616, owner._premise_target_resolver_8616(project))
    if _cyclic_return_callee_8616(project, boundary, site, resolver):
        return None
    key = _boot_return_record_key_8616(project, source, body, boundary, site, prior)
    settled = None if key is None else _settled_boot_return_record_8616(key)
    if settled is not None:
        return settled.record
    parent = RawBootCallRequest8616(source, site, prior)
    link = _descend(project, parent, body, boundary, resolver)
    if link is None:
        return None
    terminal = prove_nested_boot_return_8616(project, link, resolver)
    if terminal is None:
        return None
    record = _record(project, link, terminal, resolver)
    if key is not None and record is not None and _record_return_domain_8616(record) is not None:
        _settle_boot_return_record_8616(
            _SettledBootReturnRecord8616(key, project, source, body, boundary, prior, record),
        )
    return record


def first_linear_call_8616(body: IRFunctionArtifact, target: int) -> int | None:
    """Locate a prior ordinary call before any fork, solely to schedule proof."""
    blocks = body.blocks
    by_address = {block.addr: block for block in blocks}
    if len(by_address) != len(blocks):
        return None
    return _first_linear_call_8616(by_address, body.function_addr, target, None)


def _first_linear_call_8616(
    by_address: dict[int, IRBlock], head: int, target: int,
    retained: dict[int, tuple[IRInstr, ...]] | None,
) -> int | None:
    """Walk a private block map, stopping at the first query row or ordinary call."""
    block = by_address.pop(head, None)
    while block is not None:
        rows = block.instrs if retained is None else retained[block.addr]
        for row in rows:
            if row.addr == target:
                return None
            if row.op == "CALL" and interrupt_call_vector_8616(row) is None:
                return row.addr if type(row.addr) is int else None
        if len(block.successor_addrs) != 1:
            return None
        block = by_address.pop(block.successor_addrs[0], None)
    return None


def _has_return_candidate_8616(
    project: object, source: Real16InvocationSource8616, boundary: ExactFunctionRangeBoundary8616, site: int,
) -> bool:
    """Schedule another speculative call for a single RET or an unindexed word spill.

    This is a demand filter. The full proof still binds the caller, scoped
    callee, child calls and services. An unindexed head can only request
    that proof. The caller still needs a complete preservation record.
    """
    if owner.direct_evidence_deadline_expired_8616(project):
        return False
    decoded = owner._decoded_entry_for_callsite_8616(
        source.callsite_index, boundary, owner._decoded_instruction_map_8616(boundary), site,
        cast(DirectCallTargetResolver8616, owner._premise_target_resolver_8616(project)),
    )
    if decoded is None:
        return False
    bounds = owner._exact_boundary_for_8616(project, decoded.target_addr)
    if owner.direct_evidence_deadline_expired_8616(project):
        return False
    if bounds is None:
        from .invocation_indirect_target import starts_with_return_spill_candidate_8616

        return starts_with_return_spill_candidate_8616(project, decoded.target_addr)
    callee = real16_native_census_import_8616(project, bounds)
    return callee is not None and _single_return(callee) is not None


def prepare_boot_prefix_8616(
    project: object, source: Real16InvocationSource8616, body: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616, target: int,
) -> tuple[EntryDomainCallPreservation8616, ...]:
    """Supply an authenticated first return before the expensive downstream census."""
    boot = _invocation_boot_evidence_8616(source.boot)
    if isinstance(boot, Real16InvocationFailure8616) or startup_policy(boot.environment) is None:
        return ()
    first = first_linear_call_8616(body, target)
    allowed = owner._prefix_call_sites_8616(body, target)
    if first is not None and first not in allowed:
        return ()
    records: tuple[EntryDomainCallPreservation8616, ...] = ()
    for site in _mandatory_boot_prefix_8616(body, target, first, allowed):
        if site not in allowed:
            break
        if first is None and records and not _has_return_candidate_8616(project, source, boundary, site):
            break
        record = boot_return_record_8616(project, source, body, boundary, site, records)
        if record is None or record.failure is not None:
            break
        records += (record,)
    return records


def _mandatory_boot_prefix_8616(
    body: IRFunctionArtifact, target: int, first: int | None, allowed: frozenset[int],
) -> tuple[int, ...]:
    """Schedule dominating calls only. Every invocation still needs its own proof."""
    fallback = () if first is None else (first,)
    sites = _return_suffix(body, target)
    if sites.count(target) != 1 or (first is not None and sites[0] != first):
        return fallback
    prior = sites[:sites.index(target)]
    if len(set(prior)) != len(prior):
        return fallback
    if first is None:
        # Optional calls remain obligations of the ordinary invocation
        # census. Do not schedule them or let them alias a mandatory site.
        required = set(prior)
        if not required or not required.issubset(allowed):
            return ()
        occurrences = sum(
            1 for block in body.blocks for row in block.instrs
            if row.op == "CALL" and row.addr in required
        )
        if occurrences != len(prior):
            return ()
    return prior


@dataclass(frozen=True)
class LinearBootSplit8616:
    """Single-entry path through the first ordinary call and its continuation."""

    prefix: frozenset[int]
    tail: int
    continuation: int


def _linear_call_tail_8616(
    blocks: dict[int, IRBlock], head: int, tail: int, target: int,
) -> LinearBootSplit8616 | None:
    """Require one way forward and reject incoming edges back into the prefix."""
    prefix: set[int] = set()
    current = head
    while current in blocks and current not in prefix:
        successors = blocks[current].successor_addrs
        if len(successors) != 1 or current == target:
            return None
        prefix.add(current)
        successor = next(iter(successors))
        if current == tail:
            break
        current = successor
    else:
        return None
    if successor in prefix or successor not in blocks:
        return None
    if any(prefix.intersection(blocks[key].successor_addrs) for key in blocks.keys() - prefix):
        return None
    return LinearBootSplit8616(frozenset(prefix), tail, successor)


@dataclass(frozen=True)
class BootCallCensus8616:
    """Keep ordered calls and query cutoffs during a single invocation byte census."""

    target: int
    _blocks: dict[int, IRBlock] = field(default_factory=dict, init=False)
    _rows: dict[int, tuple[IRInstr, ...]] = field(default_factory=dict, init=False)

    def bind_block(self, block: IRBlock) -> set[int]:
        """Collect exact instruction addresses and preserve duplicate calls in IR order."""
        addresses: set[int] = set()
        rows: list[IRInstr] = []
        for row in iter(block.instrs):
            if type(row.addr) is int:
                addresses.add(row.addr)
            if row.op == "CALL" or row.addr == self.target:
                rows.append(row)
        self._blocks[block.addr] = block
        self._rows[block.addr] = tuple(rows)
        return addresses

    def work_units(self, body: IRFunctionArtifact) -> int:
        """Charge the body lookup, scope topology and rows visited by the split."""
        return len(body.blocks) + sum(
            1 + len(block.successor_addrs) + len(self._rows[key])
            for key, block in self._blocks.items()
        )

    def split(
        self, body: IRFunctionArtifact, scope: frozenset[int], site: int,
    ) -> LinearBootSplit8616 | None:
        """Require exact census membership and a unique first call on the mandatory path."""
        if site == self.target or self._blocks.keys() != scope:
            return None
        blocks = body.blocks
        by_address = {block.addr: block for block in blocks}
        if len(by_address) != len(blocks) or any(
            by_address.get(key) is not block for key, block in self._blocks.items()
        ):
            return None
        if _first_linear_call_8616(self._blocks.copy(), body.function_addr, self.target, self._rows) != site:
            return None
        calls = [
            (key, row.addr) for key, rows in self._rows.items() for row in rows
            if row.op == "CALL" and row.addr in (site, self.target)
        ]
        if len(calls) != 2 or {address for _, address in calls} != {site, self.target}:
            return None
        tail, query = (calls if calls[0][1] == site else calls[::-1])
        return _linear_call_tail_8616(self._blocks, body.function_addr, tail[0], query[0])
