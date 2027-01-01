"""Layer: IR invocation proof.

Responsibility: Replay a nested near call inside an authenticated return partition.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from functools import partial
from typing import cast

from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    DirectCallTargetResolver8616,
    build_boundary_direct_callsite_index_8616,
)
from inertia.frontend.x86_16.frontend_function_boundary import ExactFunctionRangeBoundary8616
from inertia.frontend.x86_16.frontend_near_return_continuation import NearReturnContinuationArtifact8616
from inertia.frontend.x86_16.frontend_switch_inventory import SwitchInventory8616, collect_switch_inventory_8616

from . import entry_domain_call_preservation as preservation
from . import real16_invocation_domain as domain
from .core import IRBlock, IRFunctionArtifact, IRInstr
from .entry_domain_call_preservation import EntryDomainCallPreservation8616
from .real16_path_memory8616 import PathMemory8616
from .segment_call_preservation import SegmentCallPreservationResult8616
from .segment_effect_closure import SegmentEffectClosureResult8616


def _bound_nested_call_8616(
    scope: domain.Real16InvocationDomain8616,
    artifact: IRFunctionArtifact,
    block: IRBlock,
    instruction: IRInstr,
) -> tuple[
    EntryDomainCallPreservation8616 | SegmentCallPreservationResult8616,
    domain.Real16InvocationDomain8616 | None,
] | None:
    """Select the exact direct receipt or the nested receipt and its callsite state.

    A nested receipt is the proof the return domain's census supplied for this
    interior row: an indirect call names its target's scope as the entry
    state, a direct call its own required scope. Either way the caller state
    at this row must reproduce that scope's captured call state.
    """
    if type(scope.entry_call_preservations) is not tuple or type(scope.call_preservations) is not tuple:
        return None
    direct = [record for record in scope.entry_call_preservations
              if type(record) is EntryDomainCallPreservation8616 and record.artifact is artifact
              and record.block is block and record.instruction is instruction]
    nested = [record for record in scope.call_preservations
              if type(record) is SegmentCallPreservationResult8616 and record.caller.artifact is artifact
              and record.callsite_addr == instruction.addr]
    if len(direct) + len(nested) != 1:
        return None
    if direct:
        return direct[0], direct[0].required_scope
    record = nested[0]
    if not any(row is instruction for row in block.instrs):
        return None
    target = record.indirect_target
    if target is not None:
        return record, target.scope
    return record, record.required_scope


def cross_scoped_nested_call_8616(
    ctx: domain._PathCensusContext8616, scope: domain.Real16InvocationDomain8616,
    artifact: IRFunctionArtifact, block: IRBlock, instruction: IRInstr,
    registers: dict[str, int], memory: PathMemory8616, direction: bool | None,
    returned_state: domain._PathState8616 | None = None,
) -> domain.Real16InvocationFailure8616 | None:
    """Cross only an exact child edge with current entry, bytes and complete exit effects."""
    chain = scope.chain
    if (ctx.nested_return_scope is not scope or type(chain) is not domain.Real16CallChainLink8616
            or chain.callee_artifact is not artifact or scope.project is not ctx.project):
        return domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    bound = _bound_nested_call_8616(scope, artifact, block, instruction)
    if bound is None:
        return cross_chained_probe_8616(
            ctx, chain.callee_boundary, artifact, block, instruction, registers, memory, direction, returned_state,
        )
    proof, parent = bound
    seed = domain._PathState8616(dict(registers), memory.copy(), direction)
    if parent is None or not domain._callee_entry_capture_matches_8616(seed, parent):
        return domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    prior_chain, prior_row = ctx.chain, ctx.crossing_row
    ctx.chain, ctx.crossing_row = scope.chain, (block, instruction, proof)
    try:
        if (not domain._derivation_scope_bound_8616(ctx, artifact, parent)
                or not proof.complete_for(scope)
                or not domain._feasibility_callsite_bytes_current_8616(ctx, instruction)):
            return domain._census_resource_failure_8616(ctx) or domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
        refused = domain._census_callee_bytes_8616(ctx, proof)
        if refused is not None:
            return refused
        if not domain._feasibility_code_unmodified_8616(ctx, memory):
            return domain._census_resource_failure_8616(ctx) or domain.Real16InvocationFailure8616.CALLEE_WRITE_UNPROVEN
        result = domain._callee_effects_8616(ctx, proof, seed)
        if isinstance(result, domain.Real16InvocationFailure8616):
            return result
        if not domain._feasibility_callsite_bytes_current_8616(ctx, instruction):
            return domain._census_resource_failure_8616(ctx) or domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
        returns, exits = result
        refused = domain._reconcile_call_exit_8616(proof, parent, returns, exits, registers, memory, returned_state=returned_state)
        if refused is None:
            memory.initial_device_environment_sha256 = None
        return refused
    finally:
        ctx.chain, ctx.crossing_row = prior_chain, prior_row


def _probe_boundary_8616(
    boundary: ExactFunctionRangeBoundary8616, site: int, selector: int,
) -> tuple[ExactFunctionRangeBoundary8616, int] | None:
    """Bind a current direct near edge to its caller's decoded frame proof."""
    project = boundary.project
    resolver = cast(DirectCallTargetResolver8616, preservation._premise_target_resolver_8616(project))
    if boundary.conditional_edges:
        # The provisional inventory may include every table arm. Only
        # the final scoped boundary may occupy the caller's index slot.
        index = build_boundary_direct_callsite_index_8616(
            boundary, direct_target_resolver=resolver, retain=False,
        )
    else:
        index = preservation.decoded_callsite_index_for_boundary_8616(
            project, boundary, direct_target_resolver=resolver,
        ).index
    row = preservation._decoded_entry_for_callsite_8616(
        index, boundary, preservation._decoded_instruction_map_8616(boundary), site, resolver,
    )
    if row is None or not preservation._byte_proven_probe_target_8616(project, row.target_addr):
        return None
    coordinates = row.bound_near_coordinates(boundary)
    if not isinstance(coordinates, tuple) or len(coordinates) != 2:
        return None
    continuation, target = coordinates
    base = selector << 4
    if target != row.target_addr or not all(base <= address < base + 0x10000 for address in (site, continuation, target)):
        return None
    premise = preservation.prove_near_call_frame_premise_8616(row, index, target)
    if premise is None:
        return None
    callee = preservation.mapped_entry_function_boundary_8616(project, target, premise=premise)
    if callee is None:
        return None
    returns = callee.near_return_continuations
    if type(returns) is not NearReturnContinuationArtifact8616 or not returns.proven_block_addrs:
        return None
    return callee, continuation - base


def _frame_holds_continuation_8616(
    registers: dict[str, int], memory: PathMemory8616, continuation: int,
) -> bool:
    """Require the transported little-endian return word at the actual SS:SP."""
    ss = registers.get("ss")
    sp = registers.get("sp")
    if type(ss) is not int or type(sp) is not int:
        return False
    if not 0 <= ss <= 0xffff or not 0 <= sp < 0xffff:
        return False
    address = (ss << 4) + sp
    if address + 1 >= 1 << 20:
        return False
    return all(memory.known.get(address + index) == byte
               for index, byte in enumerate(continuation.to_bytes(2, "little")))


@dataclass(frozen=True)
class _ProbeRows:
    """Verified helper inputs from this traversal, with no caller state or results."""

    boundary: ExactFunctionRangeBoundary8616
    artifact: IRFunctionArtifact
    native: tuple[tuple[int, IRBlock], ...]
    spans: tuple[tuple[int, bytes], ...]
    returns: frozenset[int]


@dataclass
class ProbeCensus8616:
    """Reuse the last helper import inside one caller replay while rebinding each fetch."""

    _last: _ProbeRows | None = None
    hits: int = 0

    def remember(
        self, ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616,
    ) -> None:
        """Retain only fully censused native instructions and return coordinates."""
        proof = boundary.near_return_continuations
        if proof is None or not boundary.reachable_instruction_addrs.issubset(ctx.machine_bytes):
            return
        spans = tuple((addr, ctx.machine_bytes[addr]) for addr in sorted(boundary.reachable_instruction_addrs))
        native = cast(dict[int, dict[int, IRBlock]], ctx.native_blocks)
        self._last = _ProbeRows(boundary, artifact, tuple(native[artifact.function_addr].items()),
                                spans, frozenset(proof.proven_block_addrs))

    def import_helper(
        self, ctx: domain._PathCensusContext8616, boundary: ExactFunctionRangeBoundary8616,
    ) -> IRFunctionArtifact | None:
        """Require the same project, partition, exits and bytes before using paired native rows."""
        prior = self._last
        proof = boundary.near_return_continuations
        if (prior is None or prior.boundary.project is not ctx.project or prior.boundary != boundary
                or proof is None or prior.returns != frozenset(proof.proven_block_addrs)):
            return domain.real16_native_census_import_8616(ctx.project, boundary)
        ctx.work_units += len(prior.spans) + len(prior.native)
        if domain._census_resource_failure_8616(ctx) is not None:
            return None
        for addr, data in prior.spans:
            if domain._loaded_bytes_8616(ctx.project, addr, len(data)) != data:
                return None
        for block in prior.artifact.blocks:
            if domain._census_block_bytes_8616(ctx, block, stop_after=None, boundary=boundary) is not None:
                return None
        addr = prior.artifact.function_addr
        cast(dict[int, dict[int, IRBlock]], ctx.native_blocks)[addr] = dict(prior.native)
        cast(dict[int, ExactFunctionRangeBoundary8616], ctx.native_block_boundaries)[addr] = boundary
        cast(set[int], ctx.censused_callees).add(addr)
        self.hits += 1
        return prior.artifact


def _probe_return_surface_8616(
    ctx: domain._PathCensusContext8616, caller: ExactFunctionRangeBoundary8616,
    artifact: IRFunctionArtifact, block: IRBlock, instruction: IRInstr,
    registers: dict[str, int], memory: PathMemory8616, probes: ProbeCensus8616 | None = None,
) -> tuple[IRFunctionArtifact, ExactFunctionRangeBoundary8616] | None:
    """Authenticate the nested caller, frame and complete native helper surface."""
    if type(caller) is not ExactFunctionRangeBoundary8616:
        return None
    if (caller.addr != artifact.function_addr or caller.project is not ctx.project
            or instruction.addr is None or registers.get("cs") != ctx.selector):
        return None
    if not any(item is block for item in artifact.blocks) or not any(row is instruction for row in block.instrs):
        return None
    if not domain._feasibility_callsite_bytes_current_8616(ctx, instruction):
        return None
    bound = _probe_boundary_8616(caller, instruction.addr, ctx.selector)
    if bound is None or not _frame_holds_continuation_8616(registers, memory, bound[1]):
        return None
    boundary = bound[0]
    callee = (domain.real16_native_census_import_8616(ctx.project, boundary) if probes is None
              else probes.import_helper(ctx, boundary))
    return None if callee is None else (callee, boundary)


def cross_chained_probe_8616(
    ctx: domain._PathCensusContext8616, caller: ExactFunctionRangeBoundary8616,
    artifact: IRFunctionArtifact, block: IRBlock, instruction: IRInstr,
    registers: dict[str, int], memory: PathMemory8616, direction: bool | None,
    returned_state: domain._PathState8616 | None, probes: ProbeCensus8616 | None = None,
) -> domain.Real16InvocationFailure8616 | None:
    """Replay a probe inside the exact chained caller before crossing a sibling CALL."""
    failure = domain._census_resource_failure_8616(ctx)
    if failure is not None:
        return failure
    surface = _probe_return_surface_8616(ctx, caller, artifact, block, instruction, registers, memory, probes)
    if surface is None:
        if probes is None:
            record = _live_boot_target_8616(ctx, caller, artifact, block, instruction, registers, memory)
            if record is not None:
                return _cross_live_boot_body_8616(ctx, record, registers, memory, direction, returned_state)
        return domain._census_resource_failure_8616(ctx) or domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    callee, boundary = surface
    failure = domain._census_helper_surface_8616(ctx, callee, boundary)
    if failure is not None:
        return failure
    if probes is not None:
        probes.remember(ctx, callee, boundary)
    if not domain._feasibility_code_unmodified_8616(ctx, memory):
        return domain._census_resource_failure_8616(ctx) or domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    seed = domain._PathState8616(dict(registers), memory.copy(), direction)
    derived = domain._simulate_helper_surface_8616(ctx, callee, boundary, seed)
    if isinstance(derived, domain.Real16InvocationFailure8616):
        return derived
    returns, exits = derived
    if (not domain._feasibility_callsite_bytes_current_8616(ctx, instruction)
            or not preservation._byte_proven_probe_target_8616(ctx.project, boundary.addr)):
        return domain._census_resource_failure_8616(ctx) or domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    return domain._transport_callee_exits_8616(
        set(preservation.SEGMENT_REGISTERS), returns, exits, registers, memory, returned_state,
    )


def probe_dependencies_current_8616(closure: SegmentEffectClosureResult8616, selector: int) -> bool:
    """Rebind a callback's exceptional return sites to their exact native edges."""
    if type(selector) is not int or not 0 <= selector <= 0xffff:
        return False
    boundary = closure.coverage.boundary
    census = closure.callsite_addrs
    probes = closure.state.probe_call_retentions
    if type(boundary) is not ExactFunctionRangeBoundary8616 or type(census) is not tuple:
        return False
    if not isinstance(probes, Mapping) or any(type(site) is not int for site in census):
        return False
    sites = frozenset(census)
    if len(sites) != len(census):
        return False
    for site, retained in probes.items():
        if type(site) is not int or site not in sites or retained != frozenset(preservation.SEGMENT_REGISTERS):
            return False
        if _probe_boundary_8616(boundary, site, selector) is None:
            return False
    return True


def nested_leaf_return_failure_8616(
    ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, block: IRBlock, instruction: IRInstr,
    registers: dict[str, int], tmps: object, entry: dict[str, int], memory: PathMemory8616,
) -> domain.Real16InvocationFailure8616 | None:
    """Require the original near IP and an unchanged selector on each actual RET."""
    refused = domain.Real16InvocationFailure8616.CS_PATH_UNPROVEN
    frame = ctx.nested_leaf_frame
    if frame is None or frame.artifact is not artifact or instruction.addr != block.instrs[-1].addr:
        return refused
    encoded = ctx.machine_bytes.get(instruction.addr)
    if encoded not in (b"\xc3", b"\xcb") or block.instrs[-1].op != "RET":
        return refused
    far = encoded == b"\xcb"
    if (entry.get("ss") != frame.ss or entry.get("sp") != frame.sp - (2 if far else 0)
            or registers.get("sp") != frame.sp + 2 or registers.get("cs") != ctx.selector
            or not _frame_holds_continuation_8616(entry, memory, frame.ip)):
        return refused
    if far and not _frame_holds_continuation_8616({"ss": frame.ss, "sp": frame.sp}, memory, ctx.selector):
        return refused
    if instruction.op == "RET":
        return None if instruction is block.instrs[-1] and instruction.dst is None else refused
    if not far or instruction.op != "MOV" or len(instruction.args) != 1:
        return refused
    value = domain._eval_atom_8616(instruction.args[0], registers, tmps)
    return None if value == ctx.selector else refused


def _native_leaf_frame_8616(
    ctx: domain._PathCensusContext8616, proof: SegmentCallPreservationResult8616, block: IRBlock,
    instruction: IRInstr, registers: dict[str, int], memory: PathMemory8616,
) -> domain.NestedLeafFrame8616 | None:
    """Bind a direct near CALL to its unique successor, callee and pushed IP."""
    site = instruction.addr
    encoded = ctx.machine_bytes.get(site)
    if len(block.successor_addrs) != 1:
        return None
    return bound_near_frame_8616(
        ctx, proof.callee.coverage.artifact, site, encoded, block.successor_addrs[0], registers, memory,
    )


def bound_near_frame_8616(
    ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, site: int | None,
    encoded: bytes | None, continuation: int, registers: dict[str, int], memory: PathMemory8616,
) -> domain.NestedLeafFrame8616 | None:
    """Bind the native E8 destination and continuation to the actual stacked offset."""
    destination = _live_near_destination_8616(ctx, site, encoded, continuation, registers, memory)
    if destination is None or destination[0] != artifact.function_addr:
        return None
    return domain.NestedLeafFrame8616(artifact, registers["ss"], registers["sp"], destination[1])


def _live_near_destination_8616(
    ctx: domain._PathCensusContext8616, site: int | None, encoded: bytes | None,
    continuation: int, registers: dict[str, int], memory: PathMemory8616,
) -> tuple[int, int] | None:
    """Recover the destination and saved IP only for the authenticated current code window."""
    if type(site) is not int or not encoded or len(encoded) != 3 or encoded[0] != 0xE8:
        return None
    base = ctx.selector << 4
    ip = site + 3 - base
    target = base + ((ip + int.from_bytes(encoded[1:], "little", signed=True)) & 0xFFFF)
    if (not 3 <= ip <= 0xFFFF or continuation != site + 3
            or registers.get("cs") != ctx.selector
            or not _frame_holds_continuation_8616(registers, memory, ip)):
        return None
    return target, ip


def cross_native_leaf_8616(
    ctx: domain._PathCensusContext8616, caller: SegmentEffectClosureResult8616, block: IRBlock,
    instruction: IRInstr, registers: dict[str, int], memory: PathMemory8616, direction: bool | None,
    returned_state: domain._PathState8616 | None,
) -> domain.Real16InvocationFailure8616 | None:
    """Replay a uniquely authenticated direct leaf with no recursive authority."""
    refused = domain.Real16InvocationFailure8616.CALLEE_WRITE_UNPROVEN
    proofs = [p for p in caller.state.call_preservations
              if type(p) is SegmentCallPreservationResult8616 and p.callsite_addr == instruction.addr]
    if len(proofs) != 1 or not caller.complete:
        return refused
    proof = proofs[0]
    if (proof.caller.artifact is not caller.coverage.artifact or proof.callee.callsite_addrs
            or not proof.complete_for(None) or not proof.callee.complete
            or not domain._feasibility_callsite_bytes_current_8616(ctx, instruction)):
        return domain._census_resource_failure_8616(ctx) or refused
    frame = _native_leaf_frame_8616(ctx, proof, block, instruction, registers, memory)
    if frame is None:
        return refused
    failure = domain._census_callee_bytes_8616(ctx, proof)
    if failure is not None:
        return failure
    if not domain._feasibility_code_unmodified_8616(ctx, memory):
        return domain._census_resource_failure_8616(ctx) or refused
    ctx.nested_leaf_frame = frame
    try:
        return _apply_leaf_8616(ctx, proof, instruction, registers, memory, direction, returned_state)
    finally:
        ctx.nested_leaf_frame = None


def _apply_leaf_8616(
    ctx: domain._PathCensusContext8616, proof: SegmentCallPreservationResult8616,
    instruction: IRInstr, registers: dict[str, int], memory: PathMemory8616,
    direction: bool | None, returned_state: domain._PathState8616 | None,
) -> domain.Real16InvocationFailure8616 | None:
    """Reconcile every crossing. Ordinary reuse also requires a fully materialized leaf."""
    seed = domain._PathState8616(dict(registers), memory.copy(), direction)
    caller = proof.caller.artifact
    scratch = ctx.feasibility_parent is not None
    settled = domain._settled_feasibility_callee_8616(ctx, proof, caller, instruction, seed) if scratch else None
    if settled is None:
        # Keep the incoming state independent of the simulation and of the
        # caller memory that exit reconciliation will modify in place.
        initial = domain._PathState8616(dict(registers), memory.copy(), direction) if scratch else seed
        nested_start = ctx.checked_stores
        result = domain._callee_effects_8616(
            ctx, proof, seed, caller=None if scratch else caller,
            instruction=None if scratch else instruction,
        )
        if isinstance(result, domain.Real16InvocationFailure8616):
            return result
        returns, exits = result
    else:
        returns = proof.callee.return_block_addrs
        exits = {
            addr: domain._PathState8616(dict(state.registers), state.memory.copy(), state.direction)
            for addr, state in settled.exits.items()
        }
    if not domain._feasibility_callsite_bytes_current_8616(ctx, instruction):
        return domain._census_resource_failure_8616(ctx) or domain.Real16InvocationFailure8616.CALLEE_WRITE_UNPROVEN
    failure = domain._reconcile_call_exit_8616(
        proof, None, returns, exits, registers, memory, returned_state=returned_state,
    )
    if failure is None:
        memory.initial_device_environment_sha256 = None
        if scratch and settled is None:
            domain._settle_feasibility_crossing_8616(
                ctx, proof, caller, instruction, initial, seed, exits, nested_start=nested_start,
            )
    return failure


def _live_boot_target_8616(
    ctx: domain._PathCensusContext8616, caller: ExactFunctionRangeBoundary8616,
    artifact: IRFunctionArtifact, block: IRBlock, instruction: IRInstr,
    registers: dict[str, int], memory: PathMemory8616,
) -> EntryDomainCallPreservation8616 | None:
    """Bind a selector-only refusal to this visit's native E8, current CS and saved IP."""
    from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616
    from inertia.semantics.direct_near_call_target_binding import DirectNearCallTargetBindingFailure8616

    from .real16_boot_return import independent_boot_child_records_8616

    link = ctx.chain
    site = instruction.addr
    if (type(link) is not domain.Real16CallChainLink8616
            or link.parent.kind is not domain.Real16InvocationKind8616.RAW_BOOT_ENTRY_PATH
            or link.callee_artifact is not artifact or link.callee_boundary is not caller
            or caller.project is not ctx.project):
        return None
    if (type(site) is not int
            or ctx.nested_leaf_frame is not None or ctx.feasibility_parent is not None
            or registers.get("cs") != ctx.selector or not domain._feasibility_callsite_bytes_current_8616(ctx, instruction)):
        return None
    rows = independent_boot_child_records_8616(
        ctx.project, artifact, caller, site, partial(resolve_direct_call_target_from_instruction_8616, ctx.project),
    )
    if len(rows) != 1:
        return None
    record = rows[0]
    if (record.failure is not preservation.EntryDomainCallPreservationFailure8616.SELECTOR_WINDOW_UNPROVED
            or record.binding is None or record.binding.failure is not DirectNearCallTargetBindingFailure8616.SELECTOR_WINDOW_UNPROVED
            or record.instruction is not instruction or record.block is not block):
        return None
    if record.entry is None or record.entry.is_far or record.callsite_addr != site:
        return None
    destination = _live_near_destination_8616(ctx, site, ctx.machine_bytes.get(site), site + 3, registers, memory)
    if destination is None:
        return None
    target, _ip = destination
    if (record.entry.bound_near_coordinates(caller) != (site + 3, target)
            or target != record.target_addr or target != record.entry.target_addr):
        return None
    return record


def _live_inventory_8616(
    ctx: domain._PathCensusContext8616, boundary: ExactFunctionRangeBoundary8616, body: IRFunctionArtifact,
) -> SwitchInventory8616 | None:
    """Require the same guarded conditional inventory and pending native dispatch."""
    from .declared_switch_dispatch import _pending_control

    head = boundary.addr
    inventory = collect_switch_inventory_8616(
        ctx.project, entry=head, selector=ctx.selector, region_start=head, region_end=head + boundary.size,
    )
    guard = inventory.guard
    if (inventory.failure is not None or guard is None
            or inventory.inventory.conditional_edges != boundary.conditional_edges
            or set(inventory.inventory.successor_edges) != set(boundary.successor_edges)
            or _pending_control(body, guard) is None):
        return None
    incoming = tuple(b.addr for b in body.blocks if guard.dispatch_addr in b.successor_addrs)
    if head == guard.dispatch_addr or incoming != (guard.guard_addr,):
        return None
    return inventory


def _live_switch_failure_8616(
    ctx: domain._PathCensusContext8616, body: IRFunctionArtifact, inventory: SwitchInventory8616,
    exits: dict[int, domain._PathState8616],
) -> domain.Real16InvocationFailure8616 | None:
    """Replay every guarded index on the actual joined memory before exporting any exit."""
    from . import invocation_indirect_target as indirect
    from .declared_switch_dispatch import _evaluate_indices

    guard = inventory.guard
    if guard is None or guard.guard_addr not in exits:
        return domain.Real16InvocationFailure8616.COVERAGE_UNBOUND
    state = exits[guard.guard_addr]
    if state.registers.get("cs") != ctx.selector:
        return domain.Real16InvocationFailure8616.CS_PATH_UNPROVEN
    block = next(b for b in body.blocks if b.addr == guard.dispatch_addr)
    initial = ctx.initial_memory
    table = inventory.table_addr
    if initial is None or table is None or state.memory.tainted:
        return domain.Real16InvocationFailure8616.CS_PATH_UNPROVEN
    from .real16_path_memory8616 import _path_byte_8616

    ctx.work_units += 2 * len(inventory.words) + len(block.instrs)
    limit = domain._census_resource_failure_8616(ctx)
    if limit is not None:
        return limit
    for index, word in enumerate(inventory.words):
        addr = table + 2 * index
        if (_path_byte_8616(addr, state.memory, initial) != (word & 0xff)
                or _path_byte_8616(addr + 1, state.memory, initial) != (word >> 8)):
            return domain.Real16InvocationFailure8616.CS_PATH_UNPROVEN
    key = (ctx.selector, table, guard, block, inventory.words)
    if ctx.verified_dispatch == key:
        return None
    path = indirect._DiscoveryStop8616(guard.guard_addr, block, state, {})
    saved = ctx.callsite_addr
    blocks = ctx.native_blocks
    # The outer CALL remains classified until this child returns. Check the
    # index replay independently, then merge even a partial ledger on refusal.
    classified = cast(set[tuple[int, int]], ctx.classified_facts)
    materialized = cast(set[tuple[int, int]], ctx.materialized_facts)
    child_classified: set[tuple[int, int]] = set()
    child_materialized: set[tuple[int, int]] = set()
    ctx.classified_facts = child_classified
    ctx.materialized_facts = child_materialized
    ctx.native_blocks = dict(cast(dict[int, object], blocks))
    try:
        result = _evaluate_indices(ctx, path, body.function_addr, inventory, guard, None)
    finally:
        ctx.callsite_addr = saved
        ctx.native_blocks = blocks
        classified.update(child_classified)
        materialized.update(child_materialized)
        ctx.classified_facts = classified
        ctx.materialized_facts = materialized
    if result.failure is not None or set(result.targets) != set(block.successor_addrs):
        return result.resource_failure or result.transfer_failure or domain.Real16InvocationFailure8616.CS_PATH_UNPROVEN
    ctx.verified_dispatch = key
    return None



def _live_body_control_bound_8616(
    ctx: domain._PathCensusContext8616, body: IRFunctionArtifact, inventory: SwitchInventory8616 | None,
) -> bool:
    """Bind pending relative jumps under live CS. Calls require separate probe replay."""
    from . import invocation_indirect_target as indirect
    from .entry_jump_domain import _instruction_gate_8616
    from .vex_terminal_jump import TerminalJumpRefusalReason8616

    pending = tuple(row for block in body.blocks for row in block.refusals)
    if body.refusals != pending:
        return False
    if not pending:
        return True
    for block in body.blocks:
        addr = block.addr
        transfers = (addr,) if block.refusals else ()
        if any(_instruction_gate_8616(block, addr, i == len(block.instrs) - 1, row, transfers) is not None
               for i, row in enumerate(block.instrs) if row.op != "CALL"):
            return False
        if not block.refusals or (inventory is not None and inventory.guard is not None
                                   and addr == inventory.guard.dispatch_addr):
            continue
        if len(block.refusals) != 1 or block.refusals[0].kind != TerminalJumpRefusalReason8616.SELECTOR_WINDOW_UNPROVED:
            return False
        native = indirect._native_block(ctx.project, addr)
        if native is None:
            return False
        fresh, opaque = indirect._discovery_block(native)
        if opaque or not fresh.instrs or fresh.instrs[-1].addr != block.instrs[-1].addr:
            return False
        target = indirect._return_path_jump_8616(ctx, native, fresh)
        if target is None or block.successor_addrs != (target,):
            return False
    return True


def _cross_live_boot_body_8616(
    ctx: domain._PathCensusContext8616, record: EntryDomainCallPreservation8616,
    registers: dict[str, int], memory: PathMemory8616, direction: bool | None,
    returned_state: domain._PathState8616 | None,
) -> domain.Real16InvocationFailure8616 | None:
    """Replay a closed body with only authenticated probe calls for this visit."""
    if record.target_addr is None or record.entry is None:
        return domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    boundary = preservation._scoped_callee_boundary_8616(ctx.project, record.target_addr, record.entry, live_selector=ctx.selector)
    if boundary is None or boundary.near_return_continuations is not None:
        return domain._census_resource_failure_8616(ctx) or domain.Real16InvocationFailure8616.COVERAGE_UNBOUND
    body = domain.real16_native_census_import_8616(ctx.project, boundary)
    if (body is None or not domain.closed_ir_boundary_cfg_8616(boundary, body)
            or not domain._instruction_census_matches_8616(boundary, body)):
        return domain.Real16InvocationFailure8616.NATIVE_EFFECT_UNPROVEN
    inventory = _live_inventory_8616(ctx, boundary, body) if boundary.conditional_edges else None
    if ((boundary.conditional_edges and inventory is None)
            or not _live_body_control_bound_8616(ctx, body, inventory)):
        return domain.Real16InvocationFailure8616.NATIVE_EFFECT_UNPROVEN
    ctx.work_units += sum(len(b.instrs) + 1 for b in body.blocks)
    calls = tuple(row for b in body.blocks for row in b.instrs if row.op == "CALL")
    if any(row.addr is None or _probe_boundary_8616(boundary, row.addr, ctx.selector) is None for row in calls):
        return domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    site = record.callsite_addr
    frame = bound_near_frame_8616(ctx, body, site, ctx.machine_bytes.get(site), site + 3, registers, memory)
    if frame is None:
        return domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    failure = domain._census_helper_surface_8616(ctx, body, boundary)
    if failure is not None:
        return failure
    if not domain._feasibility_code_unmodified_8616(ctx, memory):
        return domain._census_resource_failure_8616(ctx) or domain.Real16InvocationFailure8616.CODE_WRITE_VIOLATION
    if calls:
        frame = replace(frame, probe_caller=boundary)
    return _cross_live_boot_frame_8616(ctx, record, frame, registers, memory, direction, returned_state, inventory)


def _cross_live_boot_frame_8616(
    ctx: domain._PathCensusContext8616, record: EntryDomainCallPreservation8616, frame: domain.NestedLeafFrame8616,
    registers: dict[str, int], memory: PathMemory8616, direction: bool | None,
    returned_state: domain._PathState8616 | None, inventory: SwitchInventory8616 | None,
) -> domain.Real16InvocationFailure8616 | None:
    """Require each terminal to return through the original frame and meet all native effects."""
    body = frame.artifact
    ends = [b for b in body.blocks if not b.successor_addrs]
    if not ends or any(not b.instrs or b.instrs[-1].op != "RET" or ctx.machine_bytes.get(b.instrs[-1].addr) != b"\xc3"
                       for b in ends):
        return domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    seed = domain._PathState8616(dict(registers), memory.copy(), direction)
    ctx.nested_leaf_frame = frame
    try:
        with domain.source_bound_callee_transfer_8616(ctx, body, None):
            exits = domain._simulate_scope_8616(
                ctx, body, frozenset(b.addr for b in body.blocks), body.function_addr, seed,
                stop_after=None, callsite_addr=None, infeasible_edges=frozenset(),
            )
    finally:
        ctx.nested_leaf_frame = None
    if isinstance(exits, domain.Real16InvocationFailure8616):
        return exits
    if inventory is not None:
        failure = _live_switch_failure_8616(ctx, body, inventory, cast(dict[int, domain._PathState8616], exits))
        if failure is not None:
            return failure
    if not domain._feasibility_callsite_bytes_current_8616(ctx, record.instruction):
        return domain._census_resource_failure_8616(ctx) or domain.Real16InvocationFailure8616.NATIVE_BYTES_MISMATCH
    return domain._transport_callee_exits_8616(
        {"cs", "ss"}, frozenset(b.addr for b in ends), exits, registers, memory, returned_state,
    )
