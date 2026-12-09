"""Layer: IR invocation proof.

Responsibility: Replay a nested near call inside an authenticated return partition.
"""

from __future__ import annotations

from . import real16_invocation_domain as domain
from .core import IRBlock, IRFunctionArtifact, IRInstr
from .entry_domain_call_preservation import EntryDomainCallPreservation8616
from .real16_path_memory8616 import PathMemory8616
from .segment_call_preservation import SegmentCallPreservationResult8616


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
    interior row: a register call names its target's scope as the entry
    state, a direct call its own required scope. Either way the caller state
    at this row must reproduce that scope's captured call state.
    """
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
    target = record.register_target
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
        return domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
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
