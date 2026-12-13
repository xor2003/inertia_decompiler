# cython: language_level=3, infer_types=True
"""Recover callee stack cleanup from complete binary terminal paths.

Layer: Semantics.
Responsibility: classify immediate stack cleanup performed by every reachable
return without choosing or mutating a C calling convention.
Owns instruction effects, flags, branch meaning, and expression interpretation.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
Forbidden: source/COD/name evidence, rendered-text recovery, or prototype repair.
"""

from __future__ import annotations

import dataclasses
import operator
from collections.abc import Collection
from dataclasses import field
from typing import Any, Protocol, cast

import cython
from angr.errors import SimEngineError, SimTranslationError

from inertia.frontend.x86_16.frontend_instruction_reachability import (
    collect_instruction_reachability_8616,
    decoded_block_instructions_8616,
)
from inertia.frontend.x86_16.synthetic_call_stub_evidence import (
    is_synthetic_call_stub_8616,
)
from inertia.semantics.terminal_return_contract import (
    TerminalReturnFrameKind8616,
    TerminalStackCleanupEvidence8616,
    decoded_return_operand_bits_8616,
)

__all__ = [
    "TerminalReturnFrameKind8616",
    "TerminalStackCleanupEvidence8616",
    "collect_terminal_stack_cleanup_evidence_8616",
    "terminal_stack_cleanup_at_address_8616",
    "terminal_stack_cleanup_over_extent_8616",
]


class _FunctionSurface8616(Protocol):
    """angr function fields consumed by terminal cleanup semantics."""

    addr: cython.longlong
    block_addrs_set: Collection[cython.longlong]


class _LoadedObjectSurface8616(Protocol):
    """Loaded-object bounds used for bounded callee reachability."""

    min_addr: cython.longlong
    max_addr: cython.longlong


class _LoaderSurface8616(Protocol):
    """Third-party loader lookup needed for bodyless callee recovery."""

    def find_object_containing(self, address: cython.longlong) -> _LoadedObjectSurface8616 | None:
        """Return the loaded object containing ``address``."""
        ...


class _ProjectLoaderSurface8616(Protocol):
    """Project loader boundary used by terminal cleanup recovery."""

    loader: _LoaderSurface8616


class _ProjectCleanupCacheSurface8616(Protocol):
    """Owned project extension retaining complete immutable cleanup proofs."""

    _inertia_terminal_stack_cleanup_cache_8616: object


@dataclasses.dataclass(frozen=True, )
class _ReachableFunctionSurface8616:
    """Request-local function boundary proven by frontend reachability."""

    addr: cython.longlong
    block_addrs_set: object


@dataclasses.dataclass(frozen=True, )
class _ExtentSurface8616:
    """A recovered function's block inventory with no proved indirect target."""

    block_addrs: object
    extent: object = None
    conditional_targets: object = field(default_factory=dict)


@cython.ccall
def _terminal_cleanup_cache_8616(
    project: object,
) -> object:
    """Return the project-owned cache of complete callee cleanup proofs."""
    surface = cast(_ProjectCleanupCacheSurface8616, project)
    try:
        cache = surface._inertia_terminal_stack_cleanup_cache_8616
    except AttributeError:
        cache = {}
        surface._inertia_terminal_stack_cleanup_cache_8616 = cache
    if not isinstance(cache, dict):
        raise TypeError("terminal stack cleanup cache must be a dict")
    return cache


@cython.ccall
def _inner_instruction_8616(insn: object) -> object:
    """Return a dynamic Capstone instruction beneath an optional angr wrapper."""
    try:
        return cast(Any, insn).insn
    except AttributeError:
        return cast(Any, insn)


@cython.ccall
def _mnemonic_8616(insn: object) -> object:
    """Return a normalized mnemonic across the dynamic Capstone boundary."""
    try:
        return str(cast(Any, insn).mnemonic or "").lower()
    except AttributeError:
        try:
            return str(cast(Any, _inner_instruction_8616(insn)).mnemonic or "").lower()
        except AttributeError:
            return ""


@cython.ccall
def _fallthrough_8616(insn: object) -> int | None:
    """Return the next instruction address across the Capstone boundary."""
    try:
        address, size = cast(Any, insn).address, cast(Any, insn).size
    except AttributeError:
        inner = cast(Any, _inner_instruction_8616(insn))
        try:
            address, size = inner.address, inner.size
        except AttributeError:
            return None
    return address + size if isinstance(address, int) and isinstance(size, int) and size > 0 else None


@cython.ccall
def _instruction_address_8616(insn: object) -> int | None:
    """Return the instruction address across the Capstone boundary."""
    try:
        address = cast(Any, insn).address
    except AttributeError:
        address = cast(Any, _inner_instruction_8616(insn)).address
    return address if isinstance(address, int) else None


@cython.ccall
def _direct_target_8616(insn: object) -> int | None:
    """Return one direct branch target across the Capstone boundary."""
    inner = cast(Any, _inner_instruction_8616(insn))
    try:
        operands = tuple(inner.operands or ())
    except AttributeError:
        return None
    if len(operands) != 1:
        return None
    operand = cast(Any, operands[0])
    return operand.imm if operand.type == 2 and isinstance(operand.imm, int) else None


_RETURN_CLEANUP_IMM16_LIMIT_8616: cython.longlong = 0x10000


@cython.ccall
def _return_cleanup_8616(insn: object) -> int | None:
    """Return the decoded near/far return imm16 byte count, including plain zero."""
    inner = cast(Any, _inner_instruction_8616(insn))
    try:
        operands = tuple(inner.operands or ())
    except AttributeError:
        return None
    if not operands:
        return 0
    if len(operands) != 1:
        return None
    operand = cast(Any, operands[0])
    cleanup = operand.imm if operand.type == 2 else None
    return cleanup if isinstance(cleanup, int) and 0 <= cleanup < _RETURN_CLEANUP_IMM16_LIMIT_8616 else None


@cython.ccall
def _return_frame_kind_8616(insn: object) -> TerminalReturnFrameKind8616 | None:
    """Classify the decoded machine return-frame shape without text rendering."""
    mnemonic = _mnemonic_8616(insn)
    if mnemonic in {"retf", "lret"}:
        return TerminalReturnFrameKind8616.FAR
    if mnemonic == "iret":
        return TerminalReturnFrameKind8616.INTERRUPT
    if mnemonic.startswith("ret"):
        return TerminalReturnFrameKind8616.NEAR
    return None


@cython.ccall
def _is_conditional_branch_8616(mnemonic: object) -> cython.bint:
    """Return whether a decoded mnemonic has two control-flow successors."""
    return (mnemonic.startswith("j") and mnemonic not in {"jmp", "jmpw"}) or mnemonic.startswith("loop")


def collect_terminal_stack_cleanup_evidence_8616(
    project: object,
    function: object,
) -> TerminalStackCleanupEvidence8616:
    """Collect cleanup amounts along all bounded entry-reachable returns."""
    function_surface = cast(_FunctionSurface8616, function)
    entry = function_surface.addr
    if is_synthetic_call_stub_8616(project, entry):
        return TerminalStackCleanupEvidence8616(frozenset(), 1, 0, 0, 0, 1)
    try:
        block_addrs = frozenset(int(addr) for addr in iter(function_surface.block_addrs_set))
        entry_addr = function_surface.addr
    except AttributeError:
        block_addrs, entry_addr = frozenset(), None
    if not isinstance(entry_addr, int) or entry_addr not in block_addrs:
        return TerminalStackCleanupEvidence8616(frozenset(), 1, 0, 0, 0, 1)

    return terminal_stack_cleanup_over_extent_8616(
        project, entry_addr, _ExtentSurface8616(block_addrs),
    )


def terminal_stack_cleanup_over_extent_8616(
    project: object,
    entry_addr: cython.longlong,
    surface: object,
) -> TerminalStackCleanupEvidence8616:
    """Collect cleanup amounts along every return reachable inside one extent.

    ``surface`` names the extent's block inventory, or for a declared extent
    its closed address range, and the indirect jumps whose single target its
    owner proved (``conditional_targets`` keyed by block and instruction
    address). A successor outside the extent, or an indirect jump without a
    proven target, stays an incomplete edge.
    """
    scan = _CleanupScan8616(
        project=project,
        block_addrs=surface.block_addrs,
        extent=surface.extent,
        conditional_targets=surface.conditional_targets,
    )
    scan.follow(entry_addr)
    return _scan_evidence_8616(scan)


@cython.ccall
def _scan_evidence_8616(scan: _CleanupScan8616) -> TerminalStackCleanupEvidence8616:
    """Close one cleanup scan into its evidence record."""
    return TerminalStackCleanupEvidence8616(
        cleanup_amounts=frozenset(scan.amounts),
        raw_fact_count=scan.counts[0],
        normalized_fact_count=scan.counts[1],
        classified_fact_count=scan.counts[2],
        materialized_count=scan.counts[3],
        failure_count=scan.counts[4],
        return_frame_kinds=frozenset(scan.frame_kinds),
        return_operand_bits=frozenset(scan.operand_bits),
    )


@cython.dataclasses.dataclass
class _CleanupScan8616:
    """Bounded entry-reachable CFG walker collecting unique terminal facts."""

    project: object
    block_addrs: object
    #: Closed ``[start, end)`` range of a declared extent, or ``None``.
    extent: object = None
    #: ``(block address, indirect jump address)`` -> the single proven target.
    conditional_targets: object = field(default_factory=dict)
    amounts: object = field(default_factory=set)
    frame_kinds: object = field(default_factory=set)
    operand_bits: object = field(default_factory=set)
    counts: object = field(default_factory=lambda: [0, 0, 0, 0, 0])

    @cython.ccall
    def record_cleanup(
        self,
        cleanup: cython.longlong,
        frame_kind: TerminalReturnFrameKind8616,
        width: int | None,
    ) -> None:
        """Record one classified terminal cleanup and frame-shape fact."""
        for index in range(4):
            self.counts[index] += 1
        self.amounts.add(cleanup)
        self.frame_kinds.add(frame_kind)
        self.operand_bits.add(width)

    @cython.ccall
    def record_failure(self) -> None:
        """Record one terminal/control fact that cannot be classified."""
        self.counts[0] += 1
        self.counts[4] += 1

    def follow(self, entry_addr: cython.longlong) -> None:
        """Visit each reachable block once, including every distinct exit edge."""
        block_addr: object
        pending = [entry_addr]
        visited: set[cython.longlong] = set()
        while pending:
            block_addr = pending.pop()
            if block_addr in visited:
                continue
            visited.add(block_addr)
            try:
                insns = decoded_block_instructions_8616(
                    cast(Any, self.project), block_addr, opt_level=0
                )
            except (KeyError, SimEngineError, SimTranslationError, ValueError):
                self.record_failure()
                continue
            if not insns:
                self.record_failure()
                continue
            if any(self._follow_insn(insn, pending, block_addr) for insn in iter(insns)):
                continue
            self._enqueue_successor(_fallthrough_8616(insns[-1]), pending)

    @cython.ccall
    def _enqueue_successor(self, successor: int | None, pending: object) -> None:
        """Queue a successor inside the extent or retain an incomplete-edge refusal."""
        if isinstance(successor, int) and (
            operator.contains(self.block_addrs, successor)
            or (
                self.extent is not None
                and self.extent[0] <= successor < self.extent[1]
            )
        ):
            pending.append(successor)
        else:
            self.record_failure()

    @cython.ccall
    def _jump_successor_8616(self, insn: object, block_addr: cython.longlong) -> int | None:
        """Return a jump's direct target, else the target proven for its dispatch."""
        successor = _direct_target_8616(insn)
        if successor is None:
            address = _instruction_address_8616(insn)
            if address is not None:
                successor = self.conditional_targets.get((block_addr, address))
        return successor

    @cython.ccall
    def _follow_insn(self, insn: object, pending: object, block_addr: cython.longlong) -> cython.bint:
        """Handle one instruction; return True when its control edge was consumed."""
        frame_kind: object
        successor: object
        mnemonic = _mnemonic_8616(insn)
        if mnemonic.startswith("ret") or mnemonic == "iret":
            cleanup = _return_cleanup_8616(insn)
            frame_kind = _return_frame_kind_8616(insn)
            if isinstance(cleanup, int) and frame_kind is not None:
                self.record_cleanup(
                    cleanup,
                    frame_kind,
                    decoded_return_operand_bits_8616(_inner_instruction_8616(insn)),
                )
            else:
                self.record_failure()
            return True
        if mnemonic in {"jmp", "jmpw", "ljmp"}:
            self._enqueue_successor(self._jump_successor_8616(insn, block_addr), pending)
            return True
        if _is_conditional_branch_8616(mnemonic):
            successors = tuple(dict.fromkeys((_direct_target_8616(insn), _fallthrough_8616(insn))))
            for successor in reversed(successors):
                self._enqueue_successor(successor, pending)
            return True
        return False


@cython.ccall
def terminal_stack_cleanup_at_address_8616(
    project: object,
    address: cython.longlong,
) -> TerminalStackCleanupEvidence8616:
    """Collect cleanup from a known or bounded binary-reachable callee body.

    A registered synthetic call stub is analysis-only: its mapped placeholder
    bytes must not certify a physical RET/purge contract. The check runs
    before the cache so a proof collected before registration cannot survive
    the registry change.
    """
    cached: object
    direct: object
    function: object
    known: object
    reachable: object
    if is_synthetic_call_stub_8616(project, address):
        return TerminalStackCleanupEvidence8616(frozenset(), 1, 0, 0, 0, 1)
    cache = _terminal_cleanup_cache_8616(project)
    cached = cache.get(address)
    if cached is not None:
        return cached
    try:
        function = cast(Any, project).kb.functions.function(addr=address, create=False)
    except (AttributeError, KeyError):
        function = None
    if function is not None:
        known = collect_terminal_stack_cleanup_evidence_8616(project, function)
        if known.complete:
            cache[address] = known
            return known
    else:
        known = None
    direct = _direct_body_cleanup_evidence_8616(project, address)
    if direct is not None:
        cache[address] = direct
        return direct
    reachable = _reachable_body_cleanup_evidence_8616(project, address)
    if reachable is not None:
        cache[address] = reachable
        return reachable
    declared = _declared_extent_cleanup_evidence_8616(project, address)
    if declared is not None:
        cache[address] = declared
        return declared
    if known is not None:
        return known
    return TerminalStackCleanupEvidence8616(frozenset(), 1, 0, 0, 0, 1)


class _ProjectExtentMemoSurface8616(Protocol):
    """Owned project extension memoizing declared-extent lookups by address."""

    _inertia_terminal_declared_extent_memo_8616: object


def _declared_extent_cleanup_evidence_8616(
    project: object, address: cython.longlong,
) -> TerminalStackCleanupEvidence8616 | None:
    """Close the census over the declared extent surface, when the entry proves one.

    Runs only after the universal routes stayed incomplete. The IR owner
    decides whether ``address`` is a declared head with a conditional indirect
    edge; an absent or open surface is memoized as ``None`` so an unproved
    callee is not looked up again for every call site.
    """
    surface = cast(_ProjectExtentMemoSurface8616, project)
    try:
        memo = surface._inertia_terminal_declared_extent_memo_8616
    except AttributeError:
        memo = {}
        surface._inertia_terminal_declared_extent_memo_8616 = memo
    if not isinstance(memo, dict):
        raise TypeError("terminal declared-extent memo must be a dict")
    if address in memo:
        return memo[address]
    # Deferred import: the boundary owner sits in the IR layer.
    from inertia.ir.declared_entry_boundary import declared_extent_surface_8616

    extent = declared_extent_surface_8616(project, address)
    evidence = None if extent is None else terminal_stack_cleanup_over_extent_8616(project, address, extent)
    memo[address] = evidence
    return evidence


def _direct_body_cleanup_evidence_8616(
    project: object, address: cython.longlong
) -> TerminalStackCleanupEvidence8616 | None:
    """Classify cleanup when the callee body is a single unbranched block."""
    frame_kind: object
    terminal: object
    try:
        insns = decoded_block_instructions_8616(cast(Any, project), address, opt_level=0)
    except (KeyError, SimEngineError, SimTranslationError, ValueError):
        insns = ()
    direct_body_is_branched = any(
        _is_conditional_branch_8616(_mnemonic_8616(insn))
        or _mnemonic_8616(insn) in {"jmp", "jmpw", "ljmp"}
        for insn in iter(insns)
    )
    terminal = None if not insns or direct_body_is_branched else insns[-1]
    cleanup = (
        _return_cleanup_8616(terminal)
        if terminal is not None and _mnemonic_8616(terminal).startswith("ret")
        else None
    )
    frame_kind = _return_frame_kind_8616(terminal) if terminal is not None else None
    if not (isinstance(cleanup, int) and frame_kind is not None):
        return None
    return TerminalStackCleanupEvidence8616(
        frozenset({cleanup}),
        1,
        1,
        1,
        1,
        0,
        frozenset({frame_kind}),
        frozenset({decoded_return_operand_bits_8616(_inner_instruction_8616(terminal))}),
    )


@cython.ccall
def _reachable_body_cleanup_evidence_8616(
    project: object, address: cython.longlong
) -> TerminalStackCleanupEvidence8616 | None:
    """Classify cleanup over bounded reachable blocks in the containing object."""
    loaded: object
    try:
        loaded = cast(_ProjectLoaderSurface8616, project).loader.find_object_containing(address)
    except (AttributeError, KeyError, TypeError):
        return None
    if not (
        loaded is not None and isinstance(loaded.min_addr, int) and isinstance(loaded.max_addr, int)
    ):
        return None
    reachability = collect_instruction_reachability_8616(
        project,
        entry=address,
        region_start=loaded.min_addr,
        region_end=loaded.max_addr + 1,
    )
    # Separate instruction streams may agree on exits without being one CFG partition.
    addresses = (reachability.reachable_block_addrs if reachability.complete
                 else reachability.terminal_path_addrs)
    if not addresses:
        return None
    reachable = _ReachableFunctionSurface8616(
        address,
        frozenset(addresses),
    )
    evidence = collect_terminal_stack_cleanup_evidence_8616(project, reachable)
    return evidence if evidence.complete else None
