# cython: language_level=3, infer_types=True
"""Layer: IR.
Responsibility: consume a native invocation proof as a conditional CFG partition.

The backward cone of a returning path is insufficient: full entry reachability
after removing proved-dead edges must equal that cone. Raw blocks remain owned
by the native artifact; nothing here publishes a universal body or deletes code.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting work here
"""
from __future__ import annotations

import builtins
import dataclasses
import operator
from collections.abc import Mapping
from types import MappingProxyType

import cython

from inertia.frontend.x86_16.frontend_function_boundary import ExactFunctionRangeBoundary8616

from .core import IRBlock, IRFunctionArtifact
from .direct_evidence_deadline import direct_evidence_deadline_expired_8616
from .entry_jump_domain import (
    AdmittedTerminalJump8616,
    _materialize_terminal_jumps_8616,
    collect_pending_terminal_jumps_8616,
)
from .near_return_continuation_view import ScopedNearReturnContinuationView8616, _scope_binds_premise_8616
from .real16_declared_interrupt8616 import (
    DeclaredDeviceInfoConsumption8616,
    DeclaredInterruptService8616,
    DeclaredResizeConsumption8616,
    DeclaredServiceConsumption8616,
    DeclaredVectorConsumption8616,
    _relation_sha256_8616,
    service_relation_for_8616,
)
from .real16_invocation_domain import (
    Real16CallChainLink8616,
    Real16InvocationDomain8616,
    _BootEvidence8616,
    _invocation_boot_evidence_8616,
    prove_fresh_real16_chained_invocation_domain_8616,
)
from .scoped_control_obligations import _continuation_effective_blocks_8616, _obligation_surface_failure_8616
from .scoped_function_ir_view import ScopedFunctionCFGProjection8616
from .segment_call_preservation import segment_call_dependency_traversal_scope_8616
from .vex_terminal_jump import TerminalJumpEvidence8616

_MAX_BLOCKS = 4096


def _return_address(
    artifact: IRFunctionArtifact, proven: object,
) -> int | None:
    """Select the single native terminal covered by this bounded return rule."""
    if len(proven) != 1:
        return None
    matches = tuple(block for block in iter(artifact.blocks) if block.addr in proven)
    if len(matches) != 1 or not matches[0].instrs:
        return None
    address = matches[0].instrs[-1].addr
    return address if type(address) is int else None


def _domain_bound(
    view: ScopedNearReturnContinuationView8616, scope: Real16InvocationDomain8616,
) -> cython.bint:
    """Reauthenticate the same native entry, return target, and closed ledger."""
    failure: object
    premise: object
    domain = view.reachability_domain
    if (type(domain) is not Real16InvocationDomain8616
            or type(scope.chain) is not Real16CallChainLink8616
            or domain.chain is not scope.chain or domain.project is not scope.project
            or domain.boot is not scope.boot):
        return False
    if domain.boot_recompute is not scope.boot_recompute:
        return False
    if (view.failure is not None or view.invocation_scope is not scope
            or view.selector_proof is not None or view.selector_application is not None
            or domain.coverage is not None):
        return False
    failure, _detail, premise, proven = _obligation_surface_failure_8616(view.source_artifact, view.boundary)
    if (failure is not None or premise is not view.premise or operator.ne(proven, view.proven_block_addrs)
            or operator.ne(domain.callsite_addr, _return_address(view.source_artifact, proven))):
        return False
    counts = (view.raw_fact_count, view.normalized_fact_count, view.classified_fact_count,
              view.materialized_count, view.failure_count)
    count = len(proven) + len(domain.infeasible_edges)
    if any(type(value) is not int for value in iter(counts)) or counts != (count, count, count, count, 0):
        return False
    with segment_call_dependency_traversal_scope_8616():
        return (premise is not None
                and _scope_binds_premise_8616(scope, premise, view.source_artifact, view.boundary)
                and domain.complete)


def _reachable_successors(
    artifact: IRFunctionArtifact, domain: Real16InvocationDomain8616,
) -> object:
    """Walk the full native graph, never equating a backward cone with liveness."""
    addr: object
    if len(artifact.blocks) > _MAX_BLOCKS:
        return None
    blocks = {block.addr: block for block in iter(artifact.blocks)}
    if operator.ne(len(blocks), len(artifact.blocks)) or artifact.function_addr not in blocks:
        return None
    edges = frozenset((block.addr, target) for block in iter(artifact.blocks) for target in iter(block.successor_addrs))
    dead = frozenset(domain.infeasible_edges)
    if operator.ne(len(dead), len(domain.infeasible_edges)) or not dead <= edges:
        return None
    successors: dict[cython.longlong, tuple[cython.longlong, ...]] = {}
    pending = [artifact.function_addr]
    while pending:
        if direct_evidence_deadline_expired_8616(domain.project):
            return None
        addr = pending.pop()
        if addr in successors:
            continue
        if addr not in blocks:
            return None
        targets = tuple(target for target in iter(blocks[addr].successor_addrs) if (addr, target) not in dead)
        if operator.ne(len(targets), len(set(targets))):
            return None
        successors[addr] = targets
        pending.extend(targets)
    if operator.ne(set(successors), set(domain.path_block_addrs)):
        return None
    return successors


@cython.ccall
def _live_effective_blocks(
    view: ScopedNearReturnContinuationView8616, successors: object,
) -> object:
    """Keep the raw census, refusing every residual obligation on a live block."""
    blocks: object
    block: object
    blocks = _continuation_effective_blocks_8616(
        view.source_artifact.blocks, view.proven_block_addrs,
    )
    if blocks is None:
        return None
    exits = {addr for addr, targets in builtins.iter(successors.items()) if not targets}
    if operator.ne(exits, view.proven_block_addrs):
        return None
    for block in blocks:
        if block.addr not in successors:
            continue
        if block.refusals or not block.instrs:
            return None
        if block.addr in exits and block.instrs[-1].op != "RET":
            return None
    return blocks


@cython.ccall
def scoped_reachable_return_projection_8616(
    view: ScopedNearReturnContinuationView8616,
    consuming_scope: object,
) -> ScopedFunctionCFGProjection8616 | None:
    """Replay the proof and expose only its entry-reachable conditional edges."""
    blocks: object
    domain: object
    successors: object
    if (consuming_scope is None or type(consuming_scope) is not Real16InvocationDomain8616
            or direct_evidence_deadline_expired_8616(consuming_scope.project)
            or not _domain_bound(view, consuming_scope)):
        return None
    domain = view.reachability_domain
    assert domain is not None
    successors = _reachable_successors(view.source_artifact, domain)
    if successors is None:
        return None
    blocks = _live_effective_blocks(view, successors)
    if blocks is None:
        return None
    return _partition_projection_8616(view.source_artifact, consuming_scope, blocks, successors)


def _partition_projection_8616(
    artifact: IRFunctionArtifact, scope: Real16InvocationDomain8616,
    blocks: tuple[IRBlock, ...], successors: dict[int, tuple[int, ...]],
    applied: tuple[AdmittedTerminalJump8616, ...] = (),
) -> ScopedFunctionCFGProjection8616:
    """Retain every raw block and expose successors only for the authenticated partition."""
    predecessors: dict[cython.longlong, list[cython.longlong]] = {block.addr: [] for block in iter(blocks)}
    for source, targets in successors.items():
        for target in targets:
            predecessors[target].append(source)
    return ScopedFunctionCFGProjection8616(
        function_addr=artifact.function_addr,
        source_artifact=artifact, scope=scope, applied=applied, blocks=blocks,
        successors=MappingProxyType(successors),
        predecessors=MappingProxyType({addr: tuple(sorted(rows)) for addr, rows in builtins.iter(predecessors.items())}),
        pending=MappingProxyType({block.addr: block.refusals for block in iter(blocks)}),
        unreachable_block_addrs=frozenset(predecessors) - frozenset(successors),
    )


@cython.ccall
def prove_scoped_reachable_return_view_8616(
    project: object, artifact: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616,
    *, invocation_scope: Real16InvocationDomain8616 | None,
) -> ScopedNearReturnContinuationView8616 | None:
    """Construct a conditional return view without accepting a merely returning cone."""
    domain: object
    failure: object
    premise: object
    scope: object
    terminal: object
    scope = invocation_scope
    if (scope is None or type(scope) is not Real16InvocationDomain8616 or scope.project is not project
            or type(scope.chain) is not Real16CallChainLink8616
            or direct_evidence_deadline_expired_8616(project)):
        return None
    failure, _detail, premise, proven = _obligation_surface_failure_8616(artifact, boundary)
    terminal = _return_address(artifact, proven)
    if failure is not None or premise is None or terminal is None:
        return None
    if not _scope_binds_premise_8616(scope, premise, artifact, boundary):
        return None
    domain = prove_fresh_real16_chained_invocation_domain_8616(
        project, None, terminal, boot=scope.boot, boot_recompute=scope.boot_recompute,
        chain=scope.chain, declared_services=scope.declared_services,
    )
    if domain is None:
        return None
    count = len(proven) + len(domain.infeasible_edges)
    view = ScopedNearReturnContinuationView8616(
        source_artifact=artifact, boundary=boundary, failure=None, detail="",
        proven_block_addrs=proven, raw_fact_count=count, normalized_fact_count=count,
        classified_fact_count=count, materialized_count=count, failure_count=0,
        premise=premise, invocation_scope=scope, reachability_domain=domain,
    )
    return view if scoped_reachable_return_projection_8616(view, scope) is not None else None

def _partition_has_only_selector_obligations_8616(
    artifact: IRFunctionArtifact, successors: dict[int, tuple[int, ...]],
) -> bool:
    """Require every residual refusal to identify a selector obligation on a native block."""
    from .vex_terminal_jump import TerminalJumpRefusalReason8616

    marker = TerminalJumpRefusalReason8616.SELECTOR_WINDOW_UNPROVED
    pending = {block.addr for block in artifact.blocks if block.refusals}
    # A complete native graph needs no selector discharge when every block is clean.
    if len(successors) == len(artifact.blocks):
        return not pending and not artifact.refusals
    if any(item.kind != marker or item.block_addr != block.addr
           for block in artifact.blocks for item in block.refusals):
        return False
    return all(item.kind == marker and item.block_addr in pending for item in artifact.refusals)


def _same_return_channels_8616(
    site: Real16InvocationDomain8616 | None, scope: Real16InvocationDomain8616,
) -> bool:
    """Require the same chain, boot and exact per-call and service evidence."""
    if site is None or site.chain is not scope.chain or site.boot is not scope.boot:
        return False
    if site.boot_recompute is not scope.boot_recompute:
        return False
    return all(len(left) == len(right) and all(a is b for a, b in zip(left, right, strict=True))
               for left, right in ((site.call_preservations, scope.call_preservations),
                                   (site.entry_call_preservations, scope.entry_call_preservations),
                                   (site.declared_services, scope.declared_services)))


def _live_selector_admissions_8616(
    artifact: IRFunctionArtifact, scope: Real16InvocationDomain8616,
    successors: dict[int, tuple[int, ...]], evidence: Mapping[int, TerminalJumpEvidence8616],
    sites: tuple[Real16InvocationDomain8616, ...],
) -> tuple[AdmittedTerminalJump8616, ...] | None:
    """Prove each live pending jump at its own machine coordinate in the identical chain."""
    from .entry_jump_domain import _word_jump_form_8616
    from .real16_invocation_domain import real16_invocation_discharges_8616

    pending = collect_pending_terminal_jumps_8616(evidence)
    by_head = {site.callsite_addr: site for site in sites if type(site) is Real16InvocationDomain8616}
    if len(by_head) != len(sites):
        return None
    admitted = []
    for block in artifact.blocks:
        if block.addr not in successors or not block.refusals:
            continue
        candidate = pending.get(block.addr)
        if candidate is None or not block.instrs:
            return None
        edge = candidate.decoded
        target = edge.next_head + edge.displacement
        terminal = block.instrs[-1]
        if (not _word_jump_form_8616(edge) or terminal.op != "JMP" or terminal.addr != edge.head
                or block.successor_addrs != (target,) or successors[block.addr] != (target,)):
            return None
        site = by_head.pop(edge.head, None)
        if not _same_return_channels_8616(site, scope):
            return None
        if not real16_invocation_discharges_8616(
            site, project=scope.project, block=block, callsite_addr=edge.head, target_addr=target,
        ):
            return None
        admitted.append(AdmittedTerminalJump8616(block.addr, edge.head, target, invocation=site, invocation_scope=scope))
    return None if by_head else tuple(admitted)


@dataclasses.dataclass(frozen=True)
class ScopedNativeReturnView8616:
    """Bind a conditional native CFG to its authenticated return and retain all raw blocks."""

    source_artifact: IRFunctionArtifact
    boundary: ExactFunctionRangeBoundary8616
    invocation_scope: Real16InvocationDomain8616

    jump_sites: tuple[Real16InvocationDomain8616, ...] = ()

    @classmethod
    def from_return_domain(
        cls, artifact: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616,
        scope: Real16InvocationDomain8616,
    ) -> ScopedNativeReturnView8616:
        """Retain site-specific derivations for repeated independent projection checks."""
        from .vex_import import raw_x86_16_import_bundle_for_artifact_8616

        empty = cls(artifact, boundary, scope)
        if not any(block.refusals for block in artifact.blocks):
            return empty
        chain = scope.chain
        if (type(chain) is not Real16CallChainLink8616 or chain.callee_artifact is not artifact
                or chain.callee_boundary is not boundary or not scope.complete):
            return empty
        successors = _reachable_successors(artifact, scope)
        if successors is None or not any(b.refusals and b.addr in successors for b in artifact.blocks):
            return empty
        bundle = raw_x86_16_import_bundle_for_artifact_8616(scope.project, boundary, artifact)
        if bundle is None or bundle.artifact is not artifact:
            return empty
        sites = []
        for addr, jump in collect_pending_terminal_jumps_8616(bundle.terminal_evidence).items():
            if addr not in successors:
                continue
            site = prove_fresh_real16_chained_invocation_domain_8616(
                scope.project, None, jump.decoded.head, boot=scope.boot, boot_recompute=scope.boot_recompute,
                chain=chain, call_preservations=scope.call_preservations,
                entry_call_preservations=scope.entry_call_preservations, declared_services=scope.declared_services,
            )
            if site is None:
                return empty
            sites.append(site)
        return cls(artifact, boundary, scope, tuple(sites))

    @property
    def failure(self) -> None:
        """Construction offers a candidate; the consuming projection checks its proof."""
        return None

    def to_dict(self) -> dict[str, object]:
        """Report the terminal and pending blocks authenticated under the retained entry."""
        projection = self.cfg_projection_for(self.invocation_scope)
        return {
            "function_addr": self.source_artifact.function_addr,
            "return_addr": self.invocation_scope.callsite_addr,
            "authenticated": projection is not None,
            "unreachable_block_addrs": [] if projection is None else sorted(projection.unreachable_block_addrs),
        }

    def cfg_projection_for(self, consuming_scope: Real16InvocationDomain8616) -> ScopedFunctionCFGProjection8616 | None:
        """Require an identical current chain, a closed graph and exactly one live RET."""
        from .vex_import import raw_x86_16_import_bundle_for_artifact_8616


        artifact = self.source_artifact
        scope = self.invocation_scope
        if type(scope) is not Real16InvocationDomain8616 or scope is not consuming_scope:
            return None
        chain = scope.chain
        if (type(chain) is not Real16CallChainLink8616 or chain.callee_artifact is not artifact
                or chain.callee_boundary is not self.boundary or self.boundary.project is not scope.project):
            return None
        bundle = raw_x86_16_import_bundle_for_artifact_8616(scope.project, self.boundary, artifact)
        if bundle is None or bundle.artifact is not artifact or not scope.complete:
            return None
        successors = _reachable_successors(artifact, scope)
        if successors is None or not _partition_has_only_selector_obligations_8616(artifact, successors):
            return None
        exits = [block for block in artifact.blocks if block.addr in successors and not successors[block.addr]]
        if len(exits) != 1 or not exits[0].instrs:
            return None
        terminal = exits[0].instrs[-1]
        if terminal.op != "RET" or terminal.addr != scope.callsite_addr:
            return None
        admitted = _live_selector_admissions_8616(artifact, scope, successors, bundle.terminal_evidence, self.jump_sites)
        if admitted is None:
            return None
        blocks = _materialize_terminal_jumps_8616(artifact, admitted) if admitted else artifact.blocks
        return _partition_projection_8616(artifact, scope, blocks, successors, admitted)


def _startup_return_relation_8616(
    boot: _BootEvidence8616, caller: int, receipt: object,
) -> DeclaredInterruptService8616 | None:
    """Reconstruct a launch service using only selectors recorded by the census."""
    if isinstance(receipt, DeclaredVectorConsumption8616):
        selector = receipt.number
    elif isinstance(receipt, DeclaredResizeConsumption8616):
        selector = receipt.request_ax & 0xff
    elif isinstance(receipt, (DeclaredServiceConsumption8616, DeclaredDeviceInfoConsumption8616)):
        selector = receipt.selector
    else:
        return None
    relation = service_relation_for_8616(
        (), caller_addr=caller, callsite_addr=receipt.callsite_addr,
        vector=receipt.vector, function=receipt.function, selector=selector,
        environment_sha256=boot.environment_digest, environment=boot.environment,
    )
    if isinstance(relation, DeclaredInterruptService8616) and _relation_sha256_8616(relation) == receipt.relation_sha256:
        return relation
    return None


def _intersect_return_services_8616(
    scope: Real16InvocationDomain8616, function_addr: int, sites: frozenset[int],
    effects: dict[int, frozenset[str]],
) -> None:
    """Intersect all visits and discard a site if a receipt belongs to another caller."""
    from .segment_state_transfer import SEGMENT_REGISTERS

    relations = {_relation_sha256_8616(r): r for r in scope.declared_services if r.caller_addr == function_addr}
    boot = None
    if not scope.declared_services and scope.service_consumptions:
        boot = _invocation_boot_evidence_8616(scope.boot)
    ambiguous = set()
    for receipt in scope.service_consumptions:
        if receipt.callsite_addr not in sites:
            continue
        relation = relations.get(receipt.relation_sha256)
        if relation is None and isinstance(boot, _BootEvidence8616):
            relation = _startup_return_relation_8616(boot, function_addr, receipt)
        if relation is None or relation.callsite_addr != receipt.callsite_addr:
            ambiguous.add(receipt.callsite_addr)
            continue
        lanes = frozenset(SEGMENT_REGISTERS).intersection(relation.preserved)
        effects[receipt.callsite_addr] = effects.get(receipt.callsite_addr, lanes).intersection(lanes)
    for addr in ambiguous:
        effects.pop(addr, None)


def authenticated_return_call_segments_8616(
    artifact: IRFunctionArtifact, scope: Real16InvocationDomain8616 | None, view: object,
) -> dict[int, frozenset[str]]:
    """Recover per-site segment preservation from a complete native return census."""
    from .entry_domain_call_preservation import EntryDomainCallPreservation8616

    if type(view) is not ScopedNativeReturnView8616 or scope is None or scope is not view.invocation_scope:
        return {}
    if view.source_artifact is not artifact or type(scope.chain) is not Real16CallChainLink8616:
        return {}
    if scope.chain.callee_artifact is not artifact or not scope.complete:
        return {}
    calls = {i.addr: (b, i) for b in artifact.blocks if b.addr in scope.path_block_addrs
             for i in b.instrs if i.op == "CALL"}
    effects: dict[int, frozenset[str]] = {}
    for record in scope.entry_call_preservations:
        if type(record) is not EntryDomainCallPreservation8616 or record.artifact is not artifact:
            continue
        pair = calls.get(record.callsite_addr)
        if pair is None or record.block is not pair[0] or record.instruction is not pair[1]:
            continue
        lanes = frozenset(record.preserved_registers_for(scope))
        if lanes:
            effects[record.callsite_addr] = effects.get(record.callsite_addr, lanes).intersection(lanes)
    _intersect_return_services_8616(scope, artifact.function_addr, frozenset(calls), effects)
    return effects
