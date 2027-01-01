# cython: language_level=3, infer_types=True
"""Compose an invocation-proven indirect edge with ordinary selector discharge.

Layer: IR.
Responsibility: retain conditional raw input and expose a freshly authenticated
CFG projection only under its exact consuming call-chain entry, or under the
declared entry whose own seed discovered the edge.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting work here
"""

from __future__ import annotations

import builtins
import dataclasses
import operator
from collections.abc import Callable, Mapping, Sized
from dataclasses import field, replace
from enum import StrEnum
from types import MappingProxyType
from typing import cast

import cython

from inertia.frontend.x86_16.frontend_function_boundary import ConditionalReturnEdge8616, ExactFunctionRangeBoundary8616

from .core import IRBlock, IRFunctionArtifact, IRValue, MemSpace
from .entry_jump_domain import (
    EntryJumpDomainApplicationStatus8616,
    apply_entry_jump_domain_8616,
    prove_entry_jump_domains_8616,
)
from .entry_projection_mode import EntryProjectionMode8616
from .invocation_indirect_target import (
    DeclaredEntryIndirectTarget8616,
    InvocationIndirectTarget8616,
    _declared_seed_authority_8616,
    _seed_authority,
    discover_declared_entry_indirect_target_8616,
    discover_invocation_indirect_target_8616,
)
from .real16_invocation_domain import (
    DeclaredFunctionEntryLink8616,
    Real16CallChainLink8616,
    Real16InvocationDomain8616,
    same_real16_entry_scope_8616,
)
from .scoped_function_ir_view import ScopedFunctionCFGProjection8616
from .segment_call_preservation import (
    segment_call_dependency_traversal_scope_8616,
    settle_indirect_rediscovery_8616,
    traversal_indirect_rediscovery_8616,
)
from .source_graph_binding import ImmutableSourceGraphFacts8616, capture_immutable_source_graph_facts_8616
from .vex_import import IRImportRefusalReason8616, raw_x86_16_import_bundle_for_artifact_8616
from .vex_terminal_jump import TerminalJumpEvidence8616


class ScopedIndirectTargetFailure8616(StrEnum):
    """A scoped indirect edge never converts missing authority into coverage."""

    UNPROVED = "scoped_indirect_target_unproved"


@dataclasses.dataclass(frozen=True, )
class ScopedIndirectTargetView8616:
    """Raw native ownership plus a replay recipe; no context-free completeness."""

    project: object = field(compare=False, repr=False)
    source_artifact: IRFunctionArtifact
    boundary: ExactFunctionRangeBoundary8616
    discovery: InvocationIndirectTarget8616 | DeclaredEntryIndirectTarget8616
    invocation_scope: Real16InvocationDomain8616
    terminal_evidence: Mapping[cython.longlong, TerminalJumpEvidence8616]
    invocation_resolver: Callable[[int], Real16InvocationDomain8616 | None] | None
    source_facts: ImmutableSourceGraphFacts8616 = field(repr=False)
    failure: ScopedIndirectTargetFailure8616 | None
    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    #: Human-readable form of ``failure``; the same surface the sibling
    #: scoped views expose to the consumers that report a declared entry.
    detail: object = ""

    def to_dict(self) -> dict[str, object]:
        """Report only edges reauthenticated under this view's retained entry."""
        projection: object
        projection = self.cfg_projection_for(self.invocation_scope)
        return {
            "function_addr": self.source_artifact.function_addr,
            "boundary_addr": self.boundary.addr,
            "failure": None if self.failure is None else self.failure.value,
            "detail": self.detail,
            "authenticated": projection is not None,
            "successors": {} if projection is None else {
                str(addr): list(targets)
                for addr, targets in builtins.iter(sorted(projection.successors.items()))
            },
        }

    def cfg_projection_for(
        self, invocation: object, *,
        mode: EntryProjectionMode8616 = EntryProjectionMode8616.CONTROL_ONLY,
    ) -> ScopedFunctionCFGProjection8616 | None:
        """Reauthenticate the indirect theorem and relative obligations each use.

        ``mode`` keeps the consuming interface shared with the ordinary scoped
        views; this view always projects control only, so its projection
        carries no admitted CALL targets. Inside one dependency traversal the
        indirect-target discovery is walked once (``_rediscover_8616``); the
        proof and the application are replayed at every use.
        """
        if type(invocation) is not Real16InvocationDomain8616 or self.failure is not None:
            return None
        with segment_call_dependency_traversal_scope_8616():
            return _projection(self, invocation)

    def complete_for(
        self, consuming_scope: Real16InvocationDomain8616 | None
    ) -> cython.bint:
        """Return whether the offered entry reauthenticates this view's edge."""
        return self.cfg_projection_for(consuming_scope) is not None


@cython.ccall
def prove_scoped_indirect_target_view_8616(
    project: object, artifact: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616,
    discovery: InvocationIndirectTarget8616 | DeclaredEntryIndirectTarget8616,
    invocation_scope: Real16InvocationDomain8616,
    terminal_evidence: Mapping[cython.longlong, TerminalJumpEvidence8616], *,
    invocation_resolver: Callable[[int], Real16InvocationDomain8616 | None] | None = None,
) -> ScopedIndirectTargetView8616:
    """Build one conditional view without mutating or publishing its raw source."""
    projection: object
    view = ScopedIndirectTargetView8616(
        project, artifact, boundary, discovery, invocation_scope,
        MappingProxyType(dict(terminal_evidence)), invocation_resolver,
        capture_immutable_source_graph_facts_8616(artifact.function_addr, artifact.blocks, artifact.refusals), None,
        1, 1, 1, 0, 1,
    )
    with segment_call_dependency_traversal_scope_8616():
        projection = _projection(view, invocation_scope)
    if projection is None:
        return replace(
            view, failure=ScopedIndirectTargetFailure8616.UNPROVED,
            detail="conditional indirect edge did not reauthenticate under the consuming entry",
        )
    count = 1 + len(cast(Sized, projection.applied))
    return replace(view, raw_fact_count=count, normalized_fact_count=count,
                   classified_fact_count=count, materialized_count=count, failure_count=0)


@cython.ccall
def _bound_scope(view: ScopedIndirectTargetView8616, scope: Real16InvocationDomain8616) -> cython.bint:
    """Bind the same exact consuming entry and raw surface, then replay entry authority.

    A call-chained scope binds the same native CALL and raw callee. A declared
    scope binds the same declaration, artifact and boundary its own seed
    discovered the edge under; either way the scope must be the view's own.
    """
    if type(scope) is not Real16InvocationDomain8616 or scope.project is not view.project:
        return False
    chain = scope.chain
    if type(chain) is DeclaredFunctionEntryLink8616:
        discovery = view.discovery
        return bool(
            type(discovery) is DeclaredEntryIndirectTarget8616
            and view.boundary.project is view.project and scope.coverage is None
            and discovery.admission is chain.admission
            and chain.artifact is view.source_artifact
            and chain.boundary is view.boundary
            and same_real16_entry_scope_8616(scope, view.invocation_scope)
        )
    if type(chain) is not Real16CallChainLink8616:
        return False
    discovery = view.discovery
    return bool(
        type(discovery) is InvocationIndirectTarget8616
        and view.boundary.project is view.project and scope.coverage is None
        and chain.parent is discovery.invocation
        and chain.callsite is discovery.decoded_call
        and chain.callee_artifact is view.source_artifact
        and chain.callee_boundary is view.boundary
        and same_real16_entry_scope_8616(scope, view.invocation_scope)
    )


@cython.ccall
def _discovery_seed_authority_8616(view: ScopedIndirectTargetView8616) -> object:
    """Detach the discovery's actual scalar/memory inputs by its own route."""
    discovery = view.discovery
    if type(discovery) is InvocationIndirectTarget8616:
        return _seed_authority(discovery.invocation)
    if type(discovery) is DeclaredEntryIndirectTarget8616:
        return _declared_seed_authority_8616(
            view.project, discovery.admission,
            view.invocation_scope.boot, view.invocation_scope.boot_recompute,
        )
    return None


@cython.ccall
def _rediscover_8616(view: ScopedIndirectTargetView8616, seed: object) -> object:
    """Replay the discovery under its retained authority; a foreign shape refuses.

    Inside one ambient traversal a discovery is walked once per discovery and
    authority identities, and only a walk equal to its retained receipt
    settles. The verdict is served again while the seed authority is the one
    it was walked under; the caller re-imports the view's own bytes before
    and after, so changed bytes never inherit a settled walk. Outside a
    traversal every use walks as before.
    """
    discovery = view.discovery
    scope = view.invocation_scope
    fresh: object
    settled: object
    if type(discovery) is InvocationIndirectTarget8616:
        authorities = (discovery.invocation, discovery.decoded_call)
        settled = traversal_indirect_rediscovery_8616(discovery, authorities, seed)
        if settled is not None:
            return settled
        fresh = discover_invocation_indirect_target_8616(discovery.invocation, discovery.decoded_call)
    elif type(discovery) is DeclaredEntryIndirectTarget8616:
        authorities = (view.project, discovery.admission, scope.boot, scope.boot_recompute)
        settled = traversal_indirect_rediscovery_8616(discovery, authorities, seed)
        if settled is not None:
            return settled
        fresh = discover_declared_entry_indirect_target_8616(
            view.project, discovery.admission, scope.boot, scope.boot_recompute,
        )
    else:
        return None
    if fresh is not None and not operator.ne(fresh, discovery):
        settle_indirect_rediscovery_8616(discovery, authorities, seed, fresh)
    return fresh


def _effective_source(view: ScopedIndirectTargetView8616) -> IRFunctionArtifact | None:
    """Discharge only the singleton's pending terminal, retaining every other fact."""
    replacement: object
    block: object
    raw, receipt, boundary = view.source_artifact, view.discovery, view.boundary
    if (operator.ne(raw.function_addr, receipt.function_addr) or operator.ne(boundary.addr, raw.function_addr)
            or type(view.source_facts) is not ImmutableSourceGraphFacts8616):
        return None
    # Canonical graph equality covers every block record. Mirrored function
    # refusals are independent evidence and must survive both callback boundaries.
    live = capture_immutable_source_graph_facts_8616(raw.function_addr, raw.blocks, raw.refusals)
    if live != view.source_facts or live.function_refusals != view.source_facts.function_refusals:
        return None
    edges = boundary.conditional_edges
    if len(edges) != 1 or (edges[0].block_addr, edges[0].instruction_addr, edges[0].target_addr) != (
        receipt.block_addr, receipt.instruction_addr, receipt.target,
    ):
        return None
    if operator.ne({block.addr for block in iter(raw.blocks)}, boundary.block_addrs_set):
        return None
    changed: list[IRBlock] = []
    matches = 0
    for block in raw.blocks:
        if operator.ne(block.addr, receipt.block_addr):
            changed.append(block)
            continue
        candidate = edges[0] if isinstance(edges[0], ConditionalReturnEdge8616) else None
        replacement = _effective_block(block, receipt, candidate)
        if replacement is None:
            return None
        changed.append(replacement)
        matches += 1
    if matches != 1 or not all(
        any(item in block.refusals for block in iter(raw.blocks) if operator.eq(block.addr, item.block_addr))
        for item in iter(raw.refusals)
    ):
        return None
    return replace(raw, blocks=tuple(changed), refusals=tuple(
        item for item in iter(raw.refusals)
        if not (operator.eq(item.kind, IRImportRefusalReason8616.INDIRECT_TERMINAL_PENDING) and operator.eq(item.block_addr, receipt.block_addr))
    ))


def _effective_block(
    block: IRBlock, receipt: InvocationIndirectTarget8616 | DeclaredEntryIndirectTarget8616,
    candidate: ConditionalReturnEdge8616 | None,
) -> IRBlock | None:
    """Keep the native origin and all effects while binding the proved control value."""
    if not block.instrs or operator.ne(block.successor_addrs, () if candidate is not None else (receipt.target,)):
        return None
    terminal = block.instrs[-1]
    marker = IRImportRefusalReason8616.INDIRECT_TERMINAL_PENDING
    if (terminal.op != "JMP" or operator.ne(terminal.addr, receipt.instruction_addr) or terminal.origin is None
            or len(terminal.args) != 1 or not isinstance(terminal.args[0], IRValue)):
        return None
    if not any(operator.eq(item.kind, marker) for item in iter(block.refusals)):
        return None
    if candidate is not None:
        if type(receipt) is not InvocationIndirectTarget8616 or receipt.return_spill is None:
            return None
        if (candidate.callsite_addr != receipt.decoded_call.callsite_addr
                or candidate.data_offset != receipt.return_spill.offset):
            return None
        # POP already advanced SP. The exit is control only.
        effective = replace(terminal, op="RET", args=())
    else:
        effective = replace(terminal, args=(IRValue(MemSpace.CONST, const=receipt.target, size=4),))
    return replace(
        block, instrs=(*block.instrs[:-1], effective),
        refusals=tuple(item for item in iter(block.refusals) if operator.ne(item.kind, marker)),
    )


def _projection(
    view: ScopedIndirectTargetView8616, scope: Real16InvocationDomain8616,
) -> ScopedFunctionCFGProjection8616 | None:
    """Replay the singleton before composing the existing relative-jump theorem."""
    effective: object
    native: object
    seed: object
    if not _bound_scope(view, scope):
        return None
    seed = _discovery_seed_authority_8616(view)
    if seed is None:
        return None
    native = raw_x86_16_import_bundle_for_artifact_8616(view.project, view.boundary, view.source_artifact)
    if native is None:
        return None
    fresh = _rediscover_8616(view, seed)
    if operator.ne(fresh, view.discovery):
        return None
    effective = _effective_source(view)
    if effective is None:
        return None
    # The dispatch changes only its terminal JMP. CALL dependencies must
    # bind the unchanged native rows and survive independent replay without
    # borrowing CS preservation from the projection being proved.
    from .entry_jump_transport import universal_entry_call_records_8616

    records = universal_entry_call_records_8616(view.project, view.boundary, view.source_artifact)
    proof = prove_entry_jump_domains_8616(
        effective, native.terminal_evidence, project=view.project, invocation_resolver=view.invocation_resolver,
        call_preservations=records,
    )
    application = apply_entry_jump_domain_8616(effective, proof, invocation_scope=scope)
    if application.status is EntryJumpDomainApplicationStatus8616.STALE_INPUT:
        return None
    blocks = cast(tuple[IRBlock, ...], application.blocks)
    if any(block.refusals for block in iter(blocks)):
        return None
    if (not _bound_scope(view, scope) or _effective_source(view) is None
            or raw_x86_16_import_bundle_for_artifact_8616(view.project, view.boundary, view.source_artifact) is None):
        return None
    # Later relative-proof/native callbacks must not invalidate the earlier
    # singleton's explicit data premise while leaving callee entry unchanged.
    if operator.ne(_discovery_seed_authority_8616(view), seed):
        return None
    successors = {block.addr: block.successor_addrs for block in iter(blocks)}
    predecessors = {address: tuple(block.addr for block in iter(blocks) if address in block.successor_addrs) for address in iter(successors)}
    return ScopedFunctionCFGProjection8616(
        effective.function_addr, view.source_artifact, scope, application.applied, blocks,
        MappingProxyType(successors), MappingProxyType(predecessors),
        MappingProxyType({block.addr: block.refusals for block in iter(blocks)}),
    )
