"""Layer: IR.
Responsibility: replay a declared caller and its near callees in execution order.
Only the root supplies live registers and memory. Child declarations bound code.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from functools import partial
from typing import cast

from inertia.frontend.x86_16.declared_function_entry import DeclaredEntryMemory8616, DeclaredFunctionEntryAdmission8616

from . import declared_return_replay as returns
from . import invocation_indirect_target as indirect
from . import real16_invocation_domain as census
from .core import IRBlock, IRFunctionArtifact
from .real16_nested_return import ProbeCensus8616
from .real16_path_memory8616 import path_memory_initial_8616
from .segment_call_preservation import declared_entry_dependency_traversal_scope_8616


class CallPathFailure8616(StrEnum):
    """First obligation preventing a complete caller replay."""

    AUTHORITY = "entry_authority_unproved"
    MEMORY = "embedded_read_unproved"
    CALLER = "caller_return_unproved"
    CALLEE = "callee_return_unproved"
    RESOURCE = "call_path_resource_exhausted"
    STALE = "call_path_changed"


@dataclass(frozen=True)
class CallPath8616:
    """One root return and the ordered calls it actually made, or an atomic refusal."""

    failure: CallPathFailure8616 | None
    root: returns.ReturnReplay8616 | None = None
    calls: tuple[returns.ReturnReplay8616, ...] = ()
    failed_site: int | None = None
    cause: returns.ReturnReplay8616 | None = None
    raw_fact_count: int = 1
    normalized_fact_count: int = 0
    classified_fact_count: int = 0
    materialized_count: int = 0
    failure_count: int = 1


def _root_memory(
    project: object, root: DeclaredFunctionEntryAdmission8616, children: tuple[DeclaredFunctionEntryAdmission8616, ...],
    seed: census._PathState8616,
) -> bool:
    """Keep verified embedded observations in initial memory and all other writes in the overlay."""
    overlay = path_memory_initial_8616()
    for span in cast(tuple[DeclaredEntryMemory8616, ...], root.spec.memory):
        if not isinstance(span.data, bytes):
            return False
        start = span.address
        end = start + len(span.data)
        if root.spec.range_start <= start and end <= root.spec.range_end:
            continue
        for child in children:
            spec = child.spec
            if start >= spec.range_end or end <= spec.range_start:
                continue
            if not spec.range_start <= start < end <= spec.range_end:
                return False
            if census._loaded_bytes_8616(project, start, len(span.data)) != span.data:
                return False
            break
        else:
            overlay.apply_write(start, len(span.data), span.data)
    seed.memory = overlay
    return True


@dataclass
class _Session:
    """Hold dependency checks for one replay without sharing live state across requests."""

    project: object
    root: DeclaredFunctionEntryAdmission8616
    children: dict[int, DeclaredFunctionEntryAdmission8616]
    boot: object
    recompute: Callable[[object], object] | None
    probes: ProbeCensus8616 = field(default_factory=ProbeCensus8616)
    calls: list[returns.ReturnReplay8616] = field(default_factory=list)
    visits: list[tuple[int, int, frozenset[str]]] = field(default_factory=list)
    frames: list[tuple[int, int]] = field(default_factory=list)
    spans: dict[int, bytes] = field(default_factory=dict)
    failure: CallPath8616 | None = None

    def retain(self, ctx: census._PathCensusContext8616) -> bool:
        """Reject changed bytes even when the same code executes several times."""
        for address, data in ctx.machine_bytes.items():
            if self.spans.setdefault(address, data) != data:
                return False
        return True

    def cross(
        self, ctx: census._PathCensusContext8616, artifact: IRFunctionArtifact, block: IRBlock,
        admission: DeclaredFunctionEntryAdmission8616 | None,
    ) -> tuple[int, census._PathState8616] | None:
        """Pass the actual pushed frame to a declared callee or verify an ordinary probe."""
        site = block.instrs[-1].addr
        if site is None:
            return None
        data = ctx.machine_bytes.get(site)
        if data is None or len(data) != 3 or data[0] != 0xe8:
            return None
        if block.successor_addrs and block.successor_addrs != (site + 3,):
            return None
        if admission is None or not admission.spec.range_start <= site < site + 3 < admission.spec.range_end:
            return None
        base = ctx.selector << 4
        target = base + ((site + 3 - base + int.from_bytes(data[1:], "little", signed=True)) & 0xffff)
        child = self.children.get(target)
        if child is None:
            return indirect._declared_probe_return(ctx, artifact, block, admission, probes=self.probes)
        registers, memory = ctx.callsite_call_state, ctx.callsite_memory
        if not isinstance(registers, dict) or memory is None:
            return None
        state = census._PathState8616(registers, memory, ctx.callsite_direction)
        ctx.callsite_call_state = None
        ctx.callsite_memory = None
        ctx.callsite_direction = None
        return self._invoke(ctx, child, site, state)

    def _invoke(
        self, parent: census._PathCensusContext8616, child: DeclaredFunctionEntryAdmission8616,
        site: int, state: census._PathState8616,
    ) -> tuple[int, census._PathState8616] | None:
        """Use a function-local census under the existing shared deadline and work ledger."""
        prepared = indirect._declared_discovery_context_8616(self.project, self.root, self.boot, self.recompute)
        if prepared is None:
            self.failure = CallPath8616(CallPathFailure8616.AUTHORITY, failed_site=site)
            return None
        ctx = prepared[0]
        ctx.deadline = min(ctx.deadline, parent.deadline)
        probe = partial(indirect._declared_probe_return, probes=self.probes)
        incoming = dict(state.registers)
        replay, result = returns._replay(ctx, state, child, continuation=site + 3, call_handler=probe)
        if replay.failure is not None or result is None:
            self.failure = _refused(replay, CallPathFailure8616.CALLEE, site)
            return None
        if not self.retain(ctx):
            self.failure = CallPath8616(CallPathFailure8616.STALE, failed_site=site)
            return None
        # RET authenticates the popped offset separately from the last
        # internal branch IP retained in the transfer state.
        result.registers.pop("eip", None)
        result.registers["ip"] = site + 3 - (parent.selector << 4)
        preserved = frozenset(reg for reg in ("cs", "ss", "ds", "es", "fs", "gs")
                              if reg in incoming and result.registers.get(reg) == incoming[reg])
        target = (child.spec.entry_segment << 4) + child.spec.entry_offset
        self.visits.append((site, target, preserved))
        self.frames.append((incoming["sp"], result.registers["sp"]))
        self.calls.append(replay)
        return site + 3, result


def _refused(replay: returns.ReturnReplay8616, reason: CallPathFailure8616, site: int | None = None) -> CallPath8616:
    """Preserve both the owner and any exhausted traversal budget."""
    if replay.failure is returns.ReturnFailure8616.RESOURCE:
        reason = CallPathFailure8616.RESOURCE
    return CallPath8616(reason, failed_site=site, cause=replay)


def _bind(
    session: _Session, children: tuple[DeclaredFunctionEntryAdmission8616, ...],
) -> bool:
    """Require disjoint authenticated callee boundaries in the root selector."""
    spec = session.root.spec
    ranges = [(spec.range_start, spec.range_end)]
    for child in children:
        if indirect._declared_discovery_context_8616(session.project, child, session.boot, session.recompute) is None:
            return False
        entry = child.spec
        if entry.entry_segment != spec.entry_segment:
            return False
        if any(start < entry.range_end and entry.range_start < end for start, end in ranges):
            return False
        ranges.append((entry.range_start, entry.range_end))
        session.children[(entry.entry_segment << 4) + entry.entry_offset] = child
    return True


def replay_call_path_8616(
    project: object, root: DeclaredFunctionEntryAdmission8616, children: tuple[DeclaredFunctionEntryAdmission8616, ...],
    *, boot: object, boot_recompute: Callable[[object], object] | None,
) -> CallPath8616:
    """Check a whole declared caller path, preserving actual state through each near return."""
    return _run_session(_Session(project, root, {}, boot, boot_recompute), children)


def _run_session(session: _Session, children: tuple[DeclaredFunctionEntryAdmission8616, ...]) -> CallPath8616:
    """Keep execution and optional selector evidence on precisely the same replay."""
    project, root, boot, boot_recompute = session.project, session.root, session.boot, session.recompute
    with declared_entry_dependency_traversal_scope_8616():
        prepared = indirect._declared_discovery_context_8616(project, root, boot, boot_recompute)
        if prepared is None or not _bind(session, children):
            return CallPath8616(CallPathFailure8616.AUTHORITY)
        ctx, seed, authority = prepared
        if not _root_memory(project, root, children, seed):
            return CallPath8616(CallPathFailure8616.MEMORY)
        replay, _ = returns._replay(ctx, seed, root, call_handler=session.cross)
        if session.failure is not None:
            return session.failure
        if replay.failure is not None:
            return _refused(replay, CallPathFailure8616.CALLER)
        if not session.retain(ctx) or not indirect._producers_current():
            return CallPath8616(CallPathFailure8616.STALE)
        for addr, data in session.spans.items():
            if census._loaded_bytes_8616(project, addr, len(data)) != data:
                return CallPath8616(CallPathFailure8616.STALE)
        if indirect._declared_seed_authority_8616(project, root, boot, boot_recompute) != authority:
            return CallPath8616(CallPathFailure8616.STALE)
        if census._census_resource_failure_8616(ctx) is not None:
            return CallPath8616(CallPathFailure8616.RESOURCE)
        count = len(session.calls) + 1
        return CallPath8616(None, replay, tuple(session.calls), raw_fact_count=count, normalized_fact_count=count,
                            classified_fact_count=count, materialized_count=count, failure_count=0)


def replay_call_path_head_8616(project: object, head: int) -> CallPath8616:
    """Use installed declarations for boundaries and the selected root for all live state."""
    from .declared_entry_pipeline import _declared_source_8616
    from .entry_domain_call_preservation import _function_entry_for_head_8616

    source = _declared_source_8616(project, head)
    if source is None or (root := _function_entry_for_head_8616(source, head)) is None:
        return CallPath8616(CallPathFailure8616.AUTHORITY)
    children = tuple(entry for entry in source.function_entries if entry is not root)
    return replay_call_path_8616(project, root, children, boot=source.boot, boot_recompute=source.boot_recompute)


@dataclass(frozen=True)
class CallPathBinding8616:
    """All executed near calls and native dependencies under one exact caller seed."""

    owner: int
    root: DeclaredFunctionEntryAdmission8616
    visits: tuple[tuple[int, int, frozenset[str]], ...]
    spans: tuple[tuple[int, bytes], ...]
    frames: tuple[tuple[int, int], ...] = ()

    def balanced_near_call(self, site: int, target: int, continuation: int) -> bool:
        """Require every executed E8 to return over exactly its own two-byte SS frame."""
        if continuation != site + 3 or len(self.frames) != len(self.visits):
            return False
        found = False
        for (addr, dest, preserved), (entry, after) in zip(self.visits, self.frames, strict=True):
            if addr != site:
                continue
            if (dest != target or not {"ss", "cs"} <= preserved
                    or not 0 <= entry <= 0xFFFD or after != entry + 2):
                return False
            found = True
        return found

    def current(self, project: object) -> bool:
        """Check every fetched byte again, including ordinary probes and callee arms."""
        return id(project) == self.owner and all(
            census._loaded_bytes_8616(project, addr, len(data)) == data for addr, data in self.spans
        )

    def preserved(self, head: int, site: int, target: int) -> frozenset[str]:
        """Intersect segment equality across all visits of this exact root CALL."""
        spec = self.root.spec
        if head != (spec.entry_segment << 4) + spec.entry_offset:
            return frozenset()
        matches = [values for addr, dest, values in self.visits if addr == site and dest == target]
        if not matches:
            return frozenset()
        return matches[0].intersection(*matches[1:])


def bind_call_path_8616(
    project: object, root: DeclaredFunctionEntryAdmission8616, children: tuple[DeclaredFunctionEntryAdmission8616, ...],
    *, boot: object, boot_recompute: Callable[[object], object] | None,
) -> tuple[CallPath8616, CallPathBinding8616 | None]:
    """Export proof inputs only when the entire root replay and all returns were sealed."""
    session = _Session(project, root, {}, boot, boot_recompute)
    result = _run_session(session, children)
    if result.failure is not None or not result.calls or len(session.visits) != len(result.calls):
        return result, None
    return result, CallPathBinding8616(
        id(project), root, tuple(session.visits), tuple(sorted(session.spans.items())), tuple(session.frames),
    )
