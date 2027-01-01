# cython: language_level=3, infer_types=True
"""Invocation-bound discovery of one native indirect destination.

Layer: IR.
Responsibility: evaluate a bounded native prefix using the existing scalar and
path-memory semantics, from a caller's transported call-row state or from a
declared entry's own seed. A result is conditional discovery, never closed function
coverage or permission to register a universal successor.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting work here
"""

from __future__ import annotations

import builtins
import dataclasses
import operator
from collections.abc import Callable, Iterable
from hashlib import sha256
from itertools import chain
from typing import Protocol, cast

import cython

from inertia.frontend.x86_16.declared_function_entry import DeclaredFunctionEntryAdmission8616
from inertia.frontend.x86_16.frontend_direct_callsite_index import DecodedDirectCallsite8616
from inertia.frontend.x86_16.frontend_function_boundary import (
    ConditionalReturnEdge8616,
    ExactFunctionRangeBoundary8616,
    exact_function_range_boundary_8616,
)
from inertia.frontend.x86_16.frontend_instruction_reachability import ConditionalIndirectEdge8616
from inertia.frontend.x86_16.frontend_near_return_continuation import NearCallFramePremise8616, _InsnFacts8616
from inertia.frontend.x86_16.frontend_switch_inventory import collect_switch_inventory_8616
from inertia.semantics.direct_near_call_target_binding import prove_direct_near_call_target_binding_from_decoded_8616

from . import real16_edge_feasibility8616 as edges
from . import real16_invocation_domain as census
from . import real16_nested_return as nested
from . import vex_import as importer
from .core import IRBlock, IRFunctionArtifact, IRValue
from .real16_fused_caller_prefix import FusedCallerPrefix8616
from .real16_path_memory8616 import PathMemory8616, restore_path_memory_8616
from .segment_call_preservation import segment_call_dependency_traversal_scope_8616
from .vex_import import IRImportRefusalReason8616, _block_to_ir


@cython.ccall
def _producers() -> tuple[object, ...]:
    """Reuse existing native-import and scalar-effect producer inventories."""
    return (collect_switch_inventory_8616, exact_function_range_boundary_8616,
            nested.cross_chained_probe_8616, nested._probe_return_surface_8616, nested._probe_boundary_8616,
            nested._frame_holds_continuation_8616, _block_to_ir, *importer._native_import_producers_8616(), *census._fused_callee_producers_8616())


_CANONICAL_PRODUCERS = _producers()


def _producers_current() -> cython.bint:
    """Refuse substituted native/effect producers before granting an edge."""
    current = _producers()
    return operator.eq(len(current), len(_CANONICAL_PRODUCERS)) and all(
        actual is expected for actual, expected in builtins.iter(zip(current, _CANONICAL_PRODUCERS, strict=True))
    )


class _Factory(Protocol):
    """Angr native block boundary used only for fresh import."""

    def block(self, addr: cython.longlong, *, opt_level: cython.longlong) -> object:
        """Lift native bytes at one requested instruction boundary."""
        ...


class _Project(Protocol):
    """Third-party factory surface."""

    factory: _Factory


@dataclasses.dataclass(frozen=True)
class InvocationReturnSpill8616:
    """Unmodified direct DS slot carrying this invocation's popped near IP."""

    segment: int
    offset: int
    exit_sp: int


@dataclasses.dataclass(frozen=True, )
class InvocationIndirectTarget8616:
    """One replayable conditional edge, without complete-function authority."""

    invocation: census.Real16InvocationDomain8616
    decoded_call: DecodedDirectCallsite8616
    function_addr: cython.longlong
    block_addr: cython.longlong
    instruction_addr: cython.longlong
    target: cython.longlong
    native_spans: object
    return_spill: InvocationReturnSpill8616 | None = None

    def boundary_edge(self, premise: NearCallFramePremise8616) -> ConditionalIndirectEdge8616:
        """Keep only an intact matching frame spill outside the callee successor graph."""
        spill = self.return_spill
        if (spill is not None and premise.return_addr == self.target
                and premise.callee_addr == self.function_addr
                and premise.caller_start == self.decoded_call.caller_start
                and premise.callsite_addr == self.decoded_call.callsite_addr):
            return ConditionalReturnEdge8616(
                self.block_addr, self.instruction_addr, self.target, premise.callsite_addr, spill.offset,
            )
        return ConditionalIndirectEdge8616(self.block_addr, self.instruction_addr, self.target)


@dataclasses.dataclass(frozen=True, )
class DeclaredEntryIndirectTarget8616:
    """One replayable conditional edge of a declared entry, without function authority."""

    admission: DeclaredFunctionEntryAdmission8616
    function_addr: cython.longlong
    block_addr: cython.longlong
    instruction_addr: cython.longlong
    target: cython.longlong
    native_spans: object


@cython.ccall
def discover_invocation_indirect_target_8616(
    invocation: census.Real16InvocationDomain8616,
    decoded_call: DecodedDirectCallsite8616,
) -> InvocationIndirectTarget8616 | None:
    """Discover a singleton under fresh caller authority; unknown paths refuse.

    Consumers must replay this producer and compare the retained receipt before
    applying its edge. This API does not assert callee return or preservation.
    """
    with segment_call_dependency_traversal_scope_8616() as traversal:
        candidate = _discover(invocation, decoded_call)
        if candidate is not None and candidate.return_spill is not None:
            traversal.spill_candidates.setdefault((id(invocation), id(decoded_call)), candidate)
        return candidate


def discover_declared_entry_indirect_target_8616(
    project: object,
    admission: DeclaredFunctionEntryAdmission8616,
    boot: object,
    boot_recompute: Callable[[object], object] | None,
) -> DeclaredEntryIndirectTarget8616 | None:
    """Discover the declared entry's own pending indirect terminal under its seed.

    The entry's registers, return frame, declared overlays and unknown-memory
    policy are the identical authenticated state its later census replays, so
    no caller, transport or completed domain is required. The result is one
    conditional inventory edge — a switch table read is CS-relative data, so
    nothing here is universal. Unknown table bytes, an unknown index or a
    path that never reaches an indirect terminal refuse.
    """
    with segment_call_dependency_traversal_scope_8616():
        return _discover_declared(project, admission, boot, boot_recompute)


def _discover_declared(
    project: object,
    admission: DeclaredFunctionEntryAdmission8616,
    boot: object,
    boot_recompute: Callable[[object], object] | None,
) -> DeclaredEntryIndirectTarget8616 | None:
    """Authenticate the declaration, seed its state, then evaluate the prefix."""
    prepared = _declared_discovery_context_8616(project, admission, boot, boot_recompute)
    if prepared is None:
        return None
    ctx, state, seed_authority = prepared
    specification = admission.spec
    head = (specification.entry_segment << 4) + specification.entry_offset
    walked = _walk(ctx, head, state, admission)
    if walked is None:
        return None
    return _seal_declared_8616(
        ctx, admission, boot, boot_recompute, seed_authority,
        walked[0], walked[1], walked[2], walked[3],
    )


def _declared_discovery_context_8616(
    project: object, admission: DeclaredFunctionEntryAdmission8616,
    boot: object, boot_recompute: Callable[[object], object] | None,
) -> tuple[census._PathCensusContext8616, census._PathState8616, object] | None:
    """Bind fresh native discovery to exactly the declared entry and memory policy."""
    selector: object
    evidence: object
    seeded: object
    if not _producers_current() or type(admission) is not DeclaredFunctionEntryAdmission8616:
        return None
    evidence = census._invocation_boot_evidence_8616(boot)
    if isinstance(evidence, census.Real16InvocationFailure8616):
        return None
    if (
        census._recompute_validated_boot_8616(boot, boot_recompute) is not None
        or operator.ne(sha256(cast(bytes, evidence.source)).hexdigest(), evidence.image.file_sha256)
    ):
        return None
    initial_memory = census._invocation_initial_memory_for_authority_8616(evidence, admission)
    seeded = census._declared_entry_state_8616(project, evidence, admission)
    if initial_memory is None or not isinstance(seeded, tuple):
        return None
    selector, state = seeded[0], seeded[1]
    seed_authority = _declared_seed_authority_8616(project, admission, boot, boot_recompute)
    if seed_authority is None:
        return None
    # The discovery context carries no consuming link: the pending terminal's
    # successor is exactly what this walk computes. The later census re-runs
    # the transfer under the same declared seed and demands the edge target.
    ctx = census._PathCensusContext8616(
        project=project, selector=selector, image=evidence.image,
        boot=boot, chain=None, call_preservations=(),
        entry_call_preservations=(), declared_services=(),
        environment_digest=evidence.environment_digest, environment=evidence.environment,
        arena=evidence.arena, service_consumptions=[], stop_block_addr=None,
        callsite_addr=None, callsite_call_state=None, callsite_memory=None,
        manifest={(base, len(data)) for base, data in iter(cast(tuple[tuple[int, bytes], ...], evidence.image.chunks))},
        machine_bytes={}, native_blocks={}, checked_stores=0, censused_callees=set(),
        raw_facts=set(), normalized_facts=set(), classified_facts=set(), materialized_facts=set(),
        failures=0, work_units=0, work_limit=census._CENSUS_WORK_LIMIT_8616,
        deadline=census._census_deadline_8616(), initial_memory=initial_memory,
    )
    return ctx, state, seed_authority


def _discover(
    invocation: census.Real16InvocationDomain8616,
    decoded_call: DecodedDirectCallsite8616,
) -> InvocationIndirectTarget8616 | None:
    """Bind a current near CALL before evaluating its pending native prefix."""
    seed_authority: object
    selector: object
    surface: object
    if not _producers_current() or type(invocation) is not census.Real16InvocationDomain8616 or not invocation.complete:
        return None
    surface = census._retained_parent_census_surface_8616(invocation)
    if not isinstance(surface, tuple) or invocation.callsite_memory is None:
        return None
    caller, caller_boundary = surface
    block = census._callsite_block_8616(caller, invocation.callsite_addr)
    if isinstance(block, census.Real16InvocationFailure8616):
        return None
    calls = tuple(row for row in iter(block.instrs) if row.op == "CALL" and operator.eq(row.addr, invocation.callsite_addr))
    if len(calls) != 1:
        return None
    binding = prove_direct_near_call_target_binding_from_decoded_8616(
        invocation.project, block=block, instruction=calls[0], decoded=decoded_call, invocation=invocation,
    )
    if not binding.complete or type(binding.target_addr) is not int:
        return None
    seed_authority = _seed_authority(invocation)
    if seed_authority is None:
        return None
    evidence = census._invocation_boot_evidence_8616(invocation.boot)
    if isinstance(evidence, census.Real16InvocationFailure8616):
        return None
    registers = dict(invocation.callsite_call_state)
    selector = registers.get("cs")
    if type(selector) is not int or "ss" not in registers:
        return None
    ctx = census._PathCensusContext8616(
        project=invocation.project, selector=selector, image=evidence.image,
        boot=invocation.boot, chain=invocation.chain, call_preservations=(),
        entry_call_preservations=(), declared_services=(),
        environment_digest=evidence.environment_digest, environment=evidence.environment,
        arena=evidence.arena, service_consumptions=[], stop_block_addr=None, callsite_addr=None,
        callsite_call_state=None, callsite_memory=None,
        # The caller is protected from the first store. The census adds
        # each fetched block before transfer. Check future fetches against
        # the accumulated write overlay before sealing this discovery.
        manifest=(
            {(caller_boundary.addr, caller_boundary.size)}
            if type(invocation.chain) in (census.RawBootEntrySurface8616, census.DeclaredFunctionEntryLink8616)
            else {(base, len(data)) for base, data in iter(cast(tuple[tuple[int, bytes], ...], evidence.image.chunks))}
        ),
        machine_bytes={}, native_blocks={}, checked_stores=0, censused_callees=set(),
        raw_facts=set(), normalized_facts=set(), classified_facts=set(), materialized_facts=set(),
        failures=0, work_units=0, work_limit=census._CENSUS_WORK_LIMIT_8616,
        deadline=census._census_deadline_8616(),
        initial_memory=census._invocation_initial_memory_for_entry_8616(evidence, invocation.chain),
    )
    state = census._PathState8616(registers, restore_path_memory_8616(invocation.callsite_memory), invocation.callsite_direction)
    if operator.ne(_seed_authority(invocation), seed_authority):
        return None
    return _walk_sealed_8616(ctx, invocation, decoded_call, binding.target_addr, state, seed_authority)


@cython.ccall
def _walk_sealed_8616(
    ctx: census._PathCensusContext8616, invocation: census.Real16InvocationDomain8616,
    decoded_call: DecodedDirectCallsite8616, head: cython.longlong, state: census._PathState8616,
    seed_authority: object,
) -> InvocationIndirectTarget8616 | None:
    """Evaluate the callee prefix from the transported call-row state and seal it."""
    walked: object
    # This context belongs to this walk only. The caller census
    # records each proven store span, including same-value overwrites.
    writes: list[tuple[int, int]] = []
    ctx.scratch_writes = writes
    walked = _walk(ctx, head, state)
    if walked is None:
        return None
    spill = _return_spill_8616(
        ctx, decoded_call, state, walked[4], walked[3], walked[1].instrs[-1].addr, walked[2], writes,
    )
    return _seal(
        ctx, invocation, decoded_call, walked[0], walked[1], walked[2], walked[3], walked[4].memory, seed_authority, spill,
    )


@cython.ccall
def _walk(
    ctx: census._PathCensusContext8616, head: cython.longlong, state: census._PathState8616,
    admission: DeclaredFunctionEntryAdmission8616 | None = None,
) -> tuple | None:
    """Visit a bounded unique native path, preserving all scalar/store checks.

    Returns ``(head, block, target, spans, exit_state)`` at the first pending indirect
    terminal whose destination the live state determines, else ``None``.
    Only declared entries may cross a verified probe. Every successor must
    be unique under the live state, including the probe's return frame.
    """
    path = _walk_to_stop_8616(ctx, head, state, admission)
    if not isinstance(path, _DiscoveryStop8616):
        return None
    block = path.block
    artifact = IRFunctionArtifact(head, (block,))
    transfer = _transfer_discovery_block(ctx, artifact, block, path.state)
    if not isinstance(transfer, tuple):
        return None
    target = _target(block, transfer[0])
    if type(target) is not int:
        return None
    path.spans.update(ctx.machine_bytes)
    return (head, block, target, path.spans, transfer[1])


@dataclasses.dataclass(frozen=True)
class _DiscoveryStop8616:
    """Live state immediately before the requested terminal block."""

    predecessor: int | None
    block: IRBlock
    state: census._PathState8616
    spans: dict[int, bytes]


def _return_path_jump_8616(ctx: census._PathCensusContext8616, native: object, block: IRBlock) -> int | None:
    """Require the exact imported JMP operand and nonwrapping target under the walked CS."""
    from .entry_jump_domain import _transfer_operand_bound_8616, _word_jump_form_8616
    from .vex_terminal_jump import TerminalJumpRefusalReason8616

    fresh, _, evidence = _block_to_ir(native)
    if (evidence is None or evidence.failure is not TerminalJumpRefusalReason8616.SELECTOR_WINDOW_UNPROVED
            or evidence.refusals != block.refusals or fresh != block or not block.instrs):
        return None
    terminal = block.instrs[-1]
    decoded = evidence.decoded
    if decoded is None or terminal.op != "JMP" or terminal.addr != decoded.head or not _word_jump_form_8616(decoded):
        return None
    if terminal.origin is None or not _transfer_operand_bound_8616(terminal, terminal.origin, decoded):
        return None
    base = ctx.selector << 4
    target = decoded.next_head + decoded.displacement
    if not base <= decoded.head < decoded.next_head <= base + 0x10000 or not base <= target < base + 0x10000:
        return None
    if census._loaded_bytes_8616(ctx.project, decoded.head, len(decoded.encoding)) != decoded.encoding:
        return None
    return target


class _NativeExtent(Protocol):
    """Byte length supplied by the native block factory."""

    size: int


def _native_fallthrough_8616(native: object, block: IRBlock) -> IRBlock | None:
    """Keep an ordinary native split out of indirect destination discovery.

    The importer can synthesize a pending JMP when asked to expose an
    opaque tail. Require both its literal next PC and the original
    refusal-free successor before following the unmodified rows.
    """
    end = block.addr + cast(_NativeExtent, native).size
    if not block.instrs or block.successor_addrs != (end,):
        return None
    tail = block.instrs[-1]
    if tail.op != "JMP" or len(tail.args) != 1:
        return None
    value = tail.args[0]
    if not isinstance(value, IRValue) or value.const != end:
        return None
    raw, _, _ = _block_to_ir(native)
    if raw.refusals or not raw.instrs or raw.successor_addrs != (end,):
        return None
    if any(row.op in ("JMP", "CJMP", "CALL", "RET") for row in raw.instrs):
        return None
    return raw


def _discovery_step_8616(
    ctx: census._PathCensusContext8616, current: int, admission: DeclaredFunctionEntryAdmission8616 | None,
    stop_at_return: bool,
) -> tuple[IRBlock, bool, int | None] | None:
    """Require supported transfers and keep a returned path inside its declared extent."""
    native = _native_block(ctx.project, current)
    if native is None:
        return None
    block, pending = _discovery_block(native)
    if stop_at_return:
        size = cast(_NativeExtent, native).size
        if admission is None or not admission.spec.range_start <= current < current + size <= admission.spec.range_end:
            return None
        if block.instrs and block.instrs[-1].op == "RET" and not block.refusals:
            return block, True, None
        if block.refusals and not pending:
            expected = _return_path_jump_8616(ctx, native, block)
            return None if expected is None else (block, False, expected)
    if pending:
        straight = _native_fallthrough_8616(native, block)
        if straight is not None:
            return straight, False, straight.successor_addrs[0]
    if not _supported_block(block, admission is not None):
        return None
    return block, pending and not stop_at_return, None


_CallHandler8616 = Callable[
    [census._PathCensusContext8616, IRFunctionArtifact, IRBlock, DeclaredFunctionEntryAdmission8616 | None],
    tuple[int, census._PathState8616] | None,
]


def _scan_step_8616(
    ctx: census._PathCensusContext8616, head: int, block: IRBlock, state: census._PathState8616,
) -> census._PathState8616 | census.Real16InvocationFailure8616 | None:
    """Consume one authenticated REP comparison including its internal backedge.

    VEX exposes the repeat micro-loop. Only a decoded single instruction
    with the matching fallthrough can use the whole-instruction transfer.
    The raw block stays intact and scalar fallback never authorizes exit.
    """
    addr = block.addr
    if block.refusals or set(block.successor_addrs) != {addr, addr + 2}:
        return None
    encoded = census._loaded_bytes_8616(ctx.project, addr, 2)
    if not isinstance(encoded, bytes) or census.decoded_repeated_comparison_8616(ctx.project, addr, encoded) is None:
        return None
    whole = dataclasses.replace(block, successor_addrs=(addr + len(encoded),))
    if not census.repeated_store_candidate_shape_8616(whole, encoded):
        return None
    failure = census._census_block_bytes_8616(ctx, block, stop_after=None)
    if failure is not None:
        return failure
    if ctx.machine_bytes.get(addr) != encoded:
        return census.Real16InvocationFailure8616.NATIVE_BYTES_MISMATCH
    ctx.callsite_addr = addr
    cast(dict[int, dict[int, IRBlock]], ctx.native_blocks)[head] = {addr: whole}
    effects: list[census.RepeatedComparisonEffect8616] = []
    result = census._prepare_ordinary_path_block_8616(
        ctx, IRFunctionArtifact(head, (whole,)), whole, state, None, effects,
    )
    if isinstance(result, census.Real16InvocationFailure8616):
        return result
    if not isinstance(result, census._PathState8616) or len(effects) != 1:
        return census.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN
    return result


def _advance_discovery_8616(
    ctx: census._PathCensusContext8616, head: int, block: IRBlock, state: census._PathState8616,
    admission: DeclaredFunctionEntryAdmission8616 | None, cross: _CallHandler8616, expected: int | None,
    spans: dict[int, bytes],
) -> tuple[int, census._PathState8616] | census.Real16InvocationFailure8616 | None:
    """Advance one supported native block without publishing partial transfer facts."""
    scan = _scan_step_8616(ctx, head, block, state)
    if isinstance(scan, census.Real16InvocationFailure8616):
        return scan
    if scan is not None:
        spans.update(ctx.machine_bytes)
        return block.addr + 2, scan
    artifact = IRFunctionArtifact(head, (block,))
    transfer = _transfer_discovery_block(ctx, artifact, block, state)
    if not isinstance(transfer, tuple):
        return transfer
    prefix, result = transfer
    terminal = block.instrs[-1]
    if terminal.op == "CALL":
        return cross(ctx, artifact, block, admission)
    spans.update(ctx.machine_bytes)
    target = _target(block, prefix) if terminal.op in ("JMP", "CJMP") else expected
    if type(target) is not int or (expected is not None and target != expected):
        return None
    return target, result


def _walk_to_stop_8616(
    ctx: census._PathCensusContext8616, head: int, state: census._PathState8616,
    admission: DeclaredFunctionEntryAdmission8616 | None, *, stop_at_return: bool = False,
    call_handler: _CallHandler8616 | None = None, stop_before: int | None = None,
) -> _DiscoveryStop8616 | census.Real16InvocationFailure8616 | None:
    """Follow proven successors to the requested block, pending transfer or near return."""
    visited: set[cython.longlong] = set()
    spans: dict[cython.longlong, bytes] = {}
    previous = None
    current = head
    # A bound invocation or full caller replay may revisit a loop. Each
    # transferred block still charges the local and shared census budgets.
    cross = _declared_probe_return if call_handler is None else call_handler
    for _ in range(64 if call_handler is None else ctx.work_limit):
        if (admission is not None and call_handler is None and current in visited) or not (ctx.selector << 4) <= current < (ctx.selector << 4) + 0x10000:
            return None
        visited.add(current)
        step = _discovery_step_8616(ctx, current, admission, stop_at_return)
        if step is None:
            return None
        block, stop, expected = step
        if stop or current == stop_before:
            return _DiscoveryStop8616(previous, block, state, spans)
        previous = current
        advanced = _advance_discovery_8616(ctx, head, block, state, admission, cross, expected, spans)
        if not isinstance(advanced, tuple):
            return advanced
        current, state = advanced
    return None


@cython.ccall
def _native_block(project: object, address: cython.longlong) -> object | None:
    """Translate only known frontend decode boundary failures to refusal."""
    try:
        return cast(_Project, project).factory.block(address, opt_level=0)
    except census._DECODE_REFUSAL_TYPES_8616:
        return None


@cython.ccall
def _discovery_block(native: object) -> tuple[IRBlock, cython.bint]:
    """Reuse a tagged native jump or request explicit discovery for an opaque tail."""
    block, _, _ = _block_to_ir(native)
    for row in block.refusals:
        if row.kind is IRImportRefusalReason8616.INDIRECT_TERMINAL_PENDING:
            return block, True
    pending = not block.instrs or block.instrs[-1].op not in ("CJMP", "JMP", "RET", "CALL")
    if pending:
        block, _, _ = _block_to_ir(native, indirect_terminal_pending=True)
    return block, pending


def _transfer_discovery_block(
    ctx: census._PathCensusContext8616, artifact: IRFunctionArtifact,
    block: IRBlock, state: census._PathState8616,
) -> tuple[FusedCallerPrefix8616, census._PathState8616] | census.Real16InvocationFailure8616 | None:
    """Execute the native rows and retain the terminal state for target evaluation."""
    ctx.callsite_addr = block.instrs[-1].addr
    if census._census_block_bytes_8616(ctx, block, stop_after=None) is not None:
        return None
    cast(dict[int, dict[int, IRBlock]], ctx.native_blocks)[artifact.function_addr] = {block.addr: block}
    prefix = census._prepare_ordinary_path_block_8616(ctx, artifact, block, state, None)
    if isinstance(prefix, census.Real16InvocationFailure8616):
        return prefix
    if not isinstance(prefix, FusedCallerPrefix8616):
        return None
    result = census._resume_path_block_8616(ctx, artifact, block, prefix, None)
    if isinstance(result, census.Real16InvocationFailure8616):
        return result
    return prefix, result


def _declared_probe_return(
    ctx: census._PathCensusContext8616, artifact: IRFunctionArtifact, block: IRBlock,
    admission: DeclaredFunctionEntryAdmission8616 | None, *, probes: nested.ProbeCensus8616 | None = None,
) -> tuple[int, census._PathState8616] | None:
    """Use all conditional arms for decoding only. Replay the actual near return."""
    terminal = block.instrs[-1]
    registers, memory = ctx.callsite_call_state, ctx.callsite_memory
    if admission is None or type(registers) is not dict or memory is None or type(terminal.addr) is not int:
        return None
    spec = admission.spec
    boundary = exact_function_range_boundary_8616(ctx.project, spec.range_start, spec.range_end)
    if boundary is None:
        inventory = collect_switch_inventory_8616(
            ctx.project, entry=artifact.function_addr, region_start=spec.range_start,
            region_end=spec.range_end, selector=ctx.selector,
        )
        if inventory.failure is not None:
            return None
        boundary = exact_function_range_boundary_8616(
            ctx.project, spec.range_start, spec.range_end, conditional_edges=inventory.inventory.conditional_edges,
        )
    if boundary is None:
        return None
    encoded = ctx.machine_bytes.get(terminal.addr)
    if not encoded:
        return None
    successor = terminal.addr + len(encoded)
    if not spec.range_start <= successor < spec.range_end:
        return None
    state = census._PathState8616(cast(dict[str, int], registers), memory, ctx.callsite_direction)
    # The walk protects the entire image from new stores. Initial declared
    # data (including the table) can legitimately lie in that image. For
    # this read-only crossing check it against the declared code extent
    # and the helper bytes added by the helper census. Reject any store.
    protected = ctx.manifest
    before = ctx.checked_stores
    ctx.work_units += len(ctx.machine_bytes) + 1
    if census._census_resource_failure_8616(ctx) is not None:
        return None
    # A later call can reuse an already censused helper. Its bytes must
    # remain protected even if the helper census does not add them again.
    fetched = {(addr, len(data)) for addr, data in ctx.machine_bytes.items()}
    fetched.add((spec.range_start, spec.range_end - spec.range_start))
    ctx.manifest = fetched
    try:
        failure = nested.cross_chained_probe_8616(
            ctx, boundary, artifact, block, terminal, state.registers, memory, ctx.callsite_direction, state, probes,
        )
    finally:
        ctx.manifest = protected
    if failure is not None or ctx.checked_stores != before:
        return None
    ctx.callsite_call_state = None
    ctx.callsite_memory = None
    ctx.callsite_direction = None
    return successor, state


def _supported_block(block: IRBlock, declared: bool = False) -> cython.bint:
    """Never skip an unsupported effect or silently cross another call."""
    if not block.instrs or any(row.op == "CALL" and i + 1 < len(block.instrs) for i, row in enumerate(block.instrs)):
        return False
    if block.instrs[-1].op == "CALL":
        return declared and not block.refusals
    return bool(
        block.instrs[-1].op in ("CJMP", "JMP")
        and all(item.kind is IRImportRefusalReason8616.INDIRECT_TERMINAL_PENDING for item in iter(block.refusals))
    )


@cython.ccall
def _target(block: IRBlock, prefix: FusedCallerPrefix8616) -> int | None:
    """Use canonical known-bits branch and scalar target interpretation."""
    terminal = block.instrs[-1]
    if terminal.op == "CJMP":
        return edges._cjmp_live_successor_8616(
            terminal, block.successor_addrs,
            {name: (0xFFFFFFFF, value) for name, value in builtins.iter(prefix.registers.items())},
            {name: (0xFFFFFFFF, value) for name, value in builtins.iter(prefix.tmps.items())},
        )
    if terminal.op == "JMP" and len(terminal.args) == 1 and isinstance(terminal.args[0], IRValue):
        return census._eval_value_8616(terminal.args[0], prefix.registers, prefix.tmps)
    return None


def _unwritten_fetches_8616(
    ctx: census._PathCensusContext8616, memory: PathMemory8616, spans: Iterable[tuple[int, bytes]],
) -> bool:
    """Exclude prior writes even to a later block or the pending destination.

    The caller and every block already fetched are protected at store time.
    The final path overlay also remembers same-value and unknown writes
    before the destination was decoded. A tainted overlay proves nothing.
    """
    if memory.tainted:
        return False
    for start, data in spans:
        ctx.work_units += len(data)
        if census._census_resource_failure_8616(ctx) is not None:
            return False
        for address in range(start, start + len(data)):
            if address in memory.known or address in memory.unknown:
                return False
    return True


def _direct_slot_8616(project: object, address: int, encoded: bytes, *, pop: bool) -> int | None:
    """Bind the exact POP or JMP through the frontend's fixed DS word decoder."""
    from inertia.frontend.x86_16 import frontend_near_return_continuation as native
    from inertia.frontend.x86_16.frontend_capstone_decode import decode_exact_capstone_block_8616

    decoded = decode_exact_capstone_block_8616(project, address, encoded)
    if not decoded.complete or decoded.block is None:
        return None
    rows = native._block_facts_8616(decoded.block)
    if len(rows) != 1:
        return None
    return _direct_word_slot_8616(rows[0], pop=pop)


def starts_with_return_spill_candidate_8616(project: object, address: int) -> bool:
    """Request scoped discovery for a possible saved IP without inferring a return."""
    from inertia.frontend.x86_16 import frontend_near_return_continuation as native

    block = _native_block(project, address)
    if block is None:
        return False
    rows = native._block_facts_8616(block)
    return bool(rows and rows[0].address == address and _direct_word_slot_8616(rows[0], pop=True) is not None)


def _direct_word_slot_8616(row: _InsnFacts8616, *, pop: bool) -> int | None:
    """Share the exact fixed DS word operand check between scheduling and proof."""
    from inertia.frontend.x86_16 import frontend_near_return_continuation as native

    if row.decode_failed or row.mnemonic != ("pop" if pop else "jmp") or len(row.operands) != 1:
        return None
    if native._operand_size_override_8616(row.insn) is not False:
        return None
    return native._direct_data_offset_8616(row, row.operands[0], 2)


def _return_spill_8616(
    ctx: census._PathCensusContext8616, call: DecodedDirectCallsite8616,
    entry: census._PathState8616, exit_state: census._PathState8616,
    spans: dict[int, bytes], terminal: int, target: int, writes: list[tuple[int, int]],
) -> InvocationReturnSpill8616 | None:
    """Require the actual first POP, restored DS and no overlapping intervening store."""
    coords = call.encoded_near_coordinates()
    if coords != (target, call.target_addr) or not writes or len(writes) != ctx.checked_stores:
        return None
    ip = target - (ctx.selector << 4)
    if not 0 <= ip <= 0xffff or not nested._frame_holds_continuation_8616(entry.registers, entry.memory, ip):
        return None
    segment = entry.registers.get("ds")
    sp = exit_state.registers.get("sp")
    if segment is None or sp is None or segment != exit_state.registers.get("ds"):
        return None
    offset = _direct_slot_8616(ctx.project, call.target_addr, spans[call.target_addr], pop=True)
    if offset is None or offset != _direct_slot_8616(ctx.project, terminal, spans[terminal], pop=False):
        return None
    base = (segment << 4) + offset
    # A decoded POP can materialize as a word or two byte stores.
    pop_stores = 1 if writes[0] == (base, 2) else 2
    if pop_stores == 2 and writes[:2] != [(base, 1), (base + 1, 1)]:
        return None
    if any(start < base + 2 and start + size > base for start, size in writes[pop_stores:]):
        return None
    return InvocationReturnSpill8616(segment, offset, sp)


def _seal(
    ctx: census._PathCensusContext8616, invocation: census.Real16InvocationDomain8616,
    decoded_call: DecodedDirectCallsite8616, head: cython.longlong, block: IRBlock, target: cython.longlong,
    spans: dict[int, bytes], memory: PathMemory8616,
    seed_authority: object, spill: InvocationReturnSpill8616 | None,
) -> InvocationIndirectTarget8616 | None:
    """Keep fresh source authority and closed resource/effect accounting."""
    terminal = block.instrs[-1]
    if not isinstance(terminal.args[0], IRValue) or type(terminal.addr) is not int:
        return None
    if not (ctx.selector << 4) <= target < (ctx.selector << 4) + 0x10000:
        return None
    decoded = census._machine_census_8616(ctx, target)
    if not isinstance(decoded, dict) or target not in decoded:
        return None
    destination = ((addr, pair[1]) for addr, pair in decoded.items())
    if not _unwritten_fetches_8616(ctx, memory, chain(spans.items(), destination)):
        return None
    size, encoded = decoded[target]
    if operator.ne(census._loaded_bytes_8616(ctx.project, target, size), encoded):
        return None
    if not invocation.complete or not _producers_current() or census._census_resource_failure_8616(ctx) is not None:
        return None
    if not all(operator.eq(census._loaded_bytes_8616(ctx.project, addr, len(data)), data) for addr, data in builtins.iter(spans.items())):
        return None
    if operator.ne(_seed_authority(invocation), seed_authority):
        return None
    if ctx.failures or operator.ne(ctx.classified_facts, ctx.materialized_facts):
        return None
    return InvocationIndirectTarget8616(
        invocation, decoded_call, head, block.addr, terminal.addr, target, tuple(sorted(spans.items())), spill,
    )


@cython.ccall
def _seal_declared_8616(
    ctx: census._PathCensusContext8616, admission: DeclaredFunctionEntryAdmission8616,
    boot: object, boot_recompute: Callable[[object], object] | None, seed_authority: object,
    head: cython.longlong, block: IRBlock, target: cython.longlong, spans: dict[int, bytes],
) -> DeclaredEntryIndirectTarget8616 | None:
    """Keep the declaration's fresh authority and closed resource/effect accounting."""
    terminal = block.instrs[-1]
    if not isinstance(terminal.args[0], IRValue) or type(terminal.addr) is not int:
        return None
    if not (ctx.selector << 4) <= target < (ctx.selector << 4) + 0x10000:
        return None
    decoded = census._machine_census_8616(ctx, target)
    if not isinstance(decoded, dict) or target not in decoded:
        return None
    size, encoded = decoded[target]
    if operator.ne(census._loaded_bytes_8616(ctx.project, target, size), encoded):
        return None
    if not _producers_current() or census._census_resource_failure_8616(ctx) is not None:
        return None
    for addr, data in builtins.iter(spans.items()):
        if operator.ne(census._loaded_bytes_8616(ctx.project, addr, len(data)), data):
            return None
    if operator.ne(_declared_seed_authority_8616(ctx.project, admission, boot, boot_recompute), seed_authority):
        return None
    if ctx.failures or operator.ne(ctx.classified_facts, ctx.materialized_facts):
        return None
    return DeclaredEntryIndirectTarget8616(
        admission, head, block.addr, terminal.addr, target, tuple(sorted(spans.items())),
    )


def _declared_seed_authority_8616(
    project: object, admission: DeclaredFunctionEntryAdmission8616,
    boot: object, boot_recompute: Callable[[object], object] | None,
) -> object:
    """Detach the declaration's actual scalar/memory inputs so replay cannot replace them."""
    evidence: object
    evidence = census._invocation_boot_evidence_8616(boot)
    if isinstance(evidence, census.Real16InvocationFailure8616):
        return None
    return (
        id(project), admission, id(boot), evidence.source, evidence.environment_digest,
        evidence.image.chunks, census._recompute_validated_boot_8616(boot, boot_recompute) is None,
    )


@cython.ccall
def _seed_authority(invocation: census.Real16InvocationDomain8616) -> object:
    """Detach actual scalar/memory inputs so replay cannot silently replace them."""
    initial: object
    memory: object
    evidence = census._invocation_boot_evidence_8616(invocation.boot)
    memory = invocation.callsite_memory
    if isinstance(evidence, census.Real16InvocationFailure8616) or memory is None:
        return None
    initial = census._invocation_initial_memory_for_entry_8616(evidence, invocation.chain)
    if initial is None:
        return None
    return (
        id(invocation.project), id(invocation.boot), id(invocation.chain), invocation.callsite_addr,
        invocation.callsite_call_state, invocation.callsite_direction, memory.known, memory.unknown, memory.tainted,
        initial.chunks, initial.write_ranges, evidence.source, evidence.environment_digest,
    )


def spill_exit_candidate_8616(
    ctx: census._PathCensusContext8616, boundary: ExactFunctionRangeBoundary8616,
    block: IRBlock, site: int,
) -> ConditionalReturnEdge8616 | None:
    """Select only the bound call's terminal request, never a preceding callsite."""
    link = ctx.chain
    if type(link) is not census.Real16CallChainLink8616 or link.callee_boundary is not boundary:
        return None
    if len(boundary.conditional_edges) != 1:
        return None
    edge = boundary.conditional_edges[0]
    if type(edge) is not ConditionalReturnEdge8616 or edge.callsite_addr != link.callsite.callsite_addr:
        return None
    if (edge.instruction_addr != site or edge.block_addr != block.addr or not block.instrs
            or block.instrs[-1].op != "JMP" or block.instrs[-1].addr != site):
        return None
    return edge


def _spill_block_step_8616(
    ctx: census._PathCensusContext8616, artifact: IRFunctionArtifact, block: IRBlock,
    state: census._PathState8616, stop: int | None,
) -> tuple[int, census._PathState8616] | census.Real16InvocationFailure8616:
    """Transfer the actual bound rows and require one known destination per visit."""
    prefix = census._prepare_ordinary_path_block_8616(ctx, artifact, block, state, stop)
    if isinstance(prefix, census.Real16InvocationFailure8616):
        return prefix
    successors = block.successor_addrs
    if isinstance(prefix, census._PathState8616):
        # Whole-instruction repeat effects consume their own loop.
        if len(successors) != 1:
            return census.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN
        return successors[0], prefix
    result = census._resume_path_block_8616(ctx, artifact, block, prefix, stop)
    if isinstance(result, census.Real16InvocationFailure8616):
        return result
    target = _target(block, prefix)
    if block.instrs[-1].op not in ("CJMP", "JMP", "CALL", "RET") and len(successors) == 1:
        target = successors[0]
    if type(target) is not int:
        return census.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN
    return target, result


def _audit_spill_visit_8616(
    ctx: census._PathCensusContext8616, block: IRBlock, visited: set[int],
) -> census.Real16InvocationFailure8616 | None:
    """Charge each transition and check the frozen block for calls on first visit."""
    ctx.work_units += 1 + len(block.successor_addrs)
    if block.addr not in visited:
        ctx.work_units += len(block.instrs)
        if any(row.op == "CALL" for row in block.instrs):
            return census.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
        visited.add(block.addr)
    return census._census_resource_failure_8616(ctx)


def replay_spill_path_8616(
    ctx: census._PathCensusContext8616, artifact: IRFunctionArtifact,
    blocks: dict[int, IRBlock], dangerous: frozenset[int], seed: census._PathState8616,
    edge: ConditionalReturnEdge8616,
) -> census.Real16InvocationFailure8616 | None:
    """Census one call-free pending exit without joining distinct loop iterations.

    The full native cone has already been byte-bound. Only publish path
    membership after all transfers, including the terminal, have succeeded.
    The scoped view still replays the independent spill proof.
    """
    current = artifact.function_addr
    state = seed
    visited: set[int] = set()
    taken: set[tuple[int, int]] = set()
    alternatives: set[tuple[int, int]] = set()
    evaluated = 0
    start = ctx.work_units
    while current in dangerous:
        block = blocks[current]
        failure = _audit_spill_visit_8616(ctx, block, visited)
        if failure is not None:
            return failure
        stop = edge.instruction_addr if current == edge.block_addr else None
        step = _spill_block_step_8616(ctx, artifact, block, state, stop)
        if isinstance(step, census.Real16InvocationFailure8616):
            return step
        target, state = step
        if stop is not None:
            if target != edge.target_addr or block.successor_addrs:
                return census.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN
            failure = census._census_resource_failure_8616(ctx)
            if failure is not None:
                return failure
            ctx.edge_feasibility = census.Real16EdgeFeasibility8616.from_terminal_path(
                visited, alternatives, taken, evaluated, ctx.work_units - start,
            )
            return None
        if target not in block.successor_addrs:
            return census.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN
        if block.instrs[-1].op == "CJMP":
            evaluated += 1
            alternatives.update((current, addr) for addr in block.successor_addrs)
            taken.add((current, target))
        current = target
    return census.Real16InvocationFailure8616.CALLSITE_UNREACHABLE
