# cython: language_level=3, infer_types=True
"""Publish proven function-CFG flag liveness to one frontend lift.

Layer: IR.
Responsibility: transport typed, function-owned dead status-flag decisions from
Semantics to the custom frontend while angr rebuilds VEX. This bridge contains
no instruction semantics: it checks exact instruction addresses and write
masks, records every consumed decision, and refuses unmaterialized evidence.
Unknown or unavailable projection evidence leaves architectural flag writes in
place. The context is task-local so parallel function workers cannot share it.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations
import typing
import cython

from collections import defaultdict
from collections.abc import Callable, Iterator, MutableMapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import TYPE_CHECKING, Protocol, cast

from inertia.pipeline.errors import PipelineHardError
from inertia.semantics.status_flag_contracts import (
    STATUS_FLAGS_8616,
    StatusFlag8616,
    StatusFlagEffect8616,
    StatusFlagLivenessStats8616,
)
import dataclasses
import operator
import builtins
IRSB = typing.TypeVar("IRSB")
StatusFlagFunctionProjection8616 = typing.TypeVar("StatusFlagFunctionProjection8616")

if TYPE_CHECKING:
    from pyvex import IRSB

    from .status_flag_cfg_projection import StatusFlagFunctionProjection8616


class _ArchBoundary8616(Protocol):
    """Third-party architecture identity used to select this frontend bridge."""

    name: object


class _LiftEngineBoundary8616(Protocol):
    """Third-party angr lift engine cache invalidation surface."""

    def clear_cache(self) -> None:
        """Discard cached VEX so active decisions can be materialized."""


class _FactoryBoundary8616(Protocol):
    """Third-party angr factory surface used by the publication bridge."""

    default_engine: _LiftEngineBoundary8616


class _ProjectBoundary8616(Protocol):
    """Third-party project fields required before function-local publication."""

    arch: _ArchBoundary8616
    factory: _FactoryBoundary8616
    _inertia_original_linear_delta: cython.longlong


class _FunctionBoundary8616(Protocol):
    """Third-party function identity and diagnostics mapping."""

    addr: cython.longlong
    info: MutableMapping[str, object]


class _FunctionManagerLookupBoundary8616(Protocol):
    """Third-party knowledge-base function lookup surface."""

    def function(self, *, addr: cython.longlong, create: cython.bint) -> object | None:
        """Return one exact function without creating synthetic state."""


class _KnowledgeBaseLookupBoundary8616(Protocol):
    """Third-party knowledge base containing the function manager."""

    functions: _FunctionManagerLookupBoundary8616


class _ArtifactProjectBoundary8616(Protocol):
    """Third-party project surface used for finalized artifact lookup."""

    kb: _KnowledgeBaseLookupBoundary8616


@dataclasses.dataclass(frozen=True, order=True)
class StatusFlagLiftCandidate8616:
    """One exact instruction write with a CFG-proven dead status-bit subset."""

    instruction_address: cython.longlong
    written: StatusFlag8616
    dead_writes: StatusFlag8616


@dataclasses.dataclass(frozen=True, )
class StatusFlagLiftArtifact8616:
    """Immutable frontend evidence published for downstream validation."""

    function_address: cython.longlong
    candidates: object
    packed_preservation_addresses: object
    original_linear_delta: cython.longlong = 0
    callee_effects: tuple[tuple[cython.longlong, StatusFlagEffect8616], ...] = ()

    def covers_packed_preservation_8616(self, instruction_address: cython.longlong) -> cython.bint:
        """Match one preservation site in current or original linear space."""
        return bool(
            instruction_address in self.packed_preservation_addresses
            or (
                self.original_linear_delta
                and instruction_address + self.original_linear_delta
                in self.packed_preservation_addresses
            )
        )

    @property
    def partial_write_addresses(self) -> frozenset[cython.longlong]:
        """Return writes that retain at least one status bit and omit another."""
        return frozenset(
            candidate.instruction_address
            for candidate in iter(self.candidates)
            if operator.ne(candidate.dead_writes, candidate.written)
        )


class StatusFlagLiftArtifactSource8616(Enum):
    """Typed ownership source for a resolved status-flag lift artifact."""

    ACTIVE = "active"
    PUBLISHED = "published"


@dataclasses.dataclass(frozen=True, )
class ResolvedStatusFlagLiftArtifact8616:
    """One exact status-flag artifact and its durable ownership source."""

    artifact: StatusFlagLiftArtifact8616
    source: StatusFlagLiftArtifactSource8616


@cython.dataclasses.dataclass()
class StatusFlagLiftSession8616:
    """Function-local candidates, materialization hits, and final accounting."""

    function_address: cython.longlong
    candidates: object
    packed_preservation_addresses: frozenset[cython.longlong] = frozenset()
    projection_failure_count: cython.longlong = 0
    original_linear_delta: cython.longlong = 0
    callee_effects: tuple[tuple[cython.longlong, StatusFlagEffect8616], ...] = ()
    stats: StatusFlagLivenessStats8616 = field(
        default_factory=lambda: StatusFlagLivenessStats8616(0, 0, 0, 0, 0)
    )
    source_project: object | None = field(default=None, repr=False)
    policy_consumer_identity: object = field(default_factory=object, init=False, repr=False)
    owned_instruction_addresses: frozenset[cython.longlong] = frozenset()
    _candidate_by_address: object = field(
        init=False,
        repr=False,
    )
    _materialized_addresses: object = field(default_factory=set, init=False, repr=False)

    def __post_init__(self) -> None:
        """Index the immutable candidate surface for hot frontend lookups."""
        self._candidate_by_address = {
            candidate.instruction_address: candidate for candidate in iter(self.candidates)
        }

    @property
    def materialized_addresses(self) -> frozenset[cython.longlong]:
        """Return exact instructions whose proven flag writes were omitted."""
        return frozenset(self._materialized_addresses)

    @property
    def artifact(self) -> StatusFlagLiftArtifact8616:
        """Return immutable evidence suitable for downstream consumers."""
        return StatusFlagLiftArtifact8616(
            self.function_address, self.candidates,
            self.packed_preservation_addresses, self.original_linear_delta,
            self.callee_effects,
        )

    @cython.ccall
    def dead_write_mask(
        self,
        instruction_address: cython.longlong,
        written: StatusFlag8616,
    ) -> StatusFlag8616:
        """Consume exact authoritative candidates; the lookup index grants no proof."""
        candidate: object
        candidate_address = instruction_address
        candidate = self._candidate_by_address.get(candidate_address)
        if candidate is None and self.original_linear_delta:
            candidate_address = instruction_address + self.original_linear_delta
            candidate = self._candidate_by_address.get(candidate_address)
        normalized_written = written & STATUS_FLAGS_8616
        if (candidate is None or candidate not in self.candidates
                or operator.ne(candidate.instruction_address, candidate_address)
                or operator.ne(candidate.written, normalized_written)):
            return StatusFlag8616.NONE
        self._materialized_addresses.add(candidate_address)
        return candidate.dead_writes

    @cython.ccall
    def finalize(self) -> None:
        """Close publication counters and reject wholly unconsumed evidence."""
        classified_count = len(self.candidates)
        materialized_count = len(self._materialized_addresses)
        failure_count = self.projection_failure_count + classified_count - materialized_count
        details = {
            "raw_fact_count": classified_count,
            "normalized_fact_count": classified_count,
            "classified_fact_count": classified_count,
            "materialized_count": materialized_count,
            "failure_count": failure_count,
        }
        if classified_count > 0 and materialized_count == 0:
            raise PipelineHardError(
                "proven dead status-flag writes were not consumed by the frontend lifter",
                layer="ir:status_flag_lift_context",
                function_addr=self.function_address,
                details=details,
            )
        self.stats = StatusFlagLivenessStats8616(
            classified_count,
            classified_count,
            classified_count,
            materialized_count,
            failure_count,
        )


_active_session: ContextVar[StatusFlagLiftSession8616 | None] = ContextVar(
    "x86_16_active_status_flag_lift_session", default=None
)


@dataclasses.dataclass(frozen=True, )
class StatusFlagNativeSource8616:
    """Exact source project and optional owned function head for one lift."""

    project: object
    function_address: int | None


class _NativeLiftEngineBoundary8616(Protocol):
    """Third-party engine fields authenticating the actual lazy lift source."""

    project: object | None
    _inertia_status_flag_policy_key_8616: object

    def clear_cache(self) -> None:
        """Discard engine VEX when its effective flag policy changes."""


_native_lift_vex_8616: Callable[..., IRSB] | None = None


_active_native_source: ContextVar[StatusFlagNativeSource8616 | None] = ContextVar(
    "x86_16_status_flag_native_source", default=None
)


def status_flag_native_policy_key_8616(
    project: object, function_address: int | None,
) -> tuple[object, ...]:
    """Snapshot the policy a requested native import will consume, excluding hits."""
    session: object
    session = _active_session.get()
    if (session is None or session.source_project is not project
            or operator.ne(session.function_address, function_address)):
        return ()
    return (
        id(project), session.policy_consumer_identity,
        session.function_address, session.original_linear_delta,
        session.owned_instruction_addresses,
        tuple((candidate.instruction_address, int(candidate.written), int(candidate.dead_writes))
              for candidate in iter(session.candidates)),
        tuple(sorted((address, candidate.instruction_address, int(candidate.written), int(candidate.dead_writes))
                     for address, candidate in builtins.iter(session._candidate_by_address.items()))),
        session.packed_preservation_addresses,
        tuple((address, int(effect.reads), int(effect.overwrites))
              for address, effect in iter(session.callee_effects)),
    )


def _source_bound_lift_vex_8616(self: object, *args: object, **kwargs: object) -> IRSB:
    """Bind actual engine ownership before lazy lifting or native-cache lookup."""
    ambient: object
    original: object
    previous: object
    project: object
    original = _native_lift_vex_8616
    if original is None:
        raise RuntimeError("status-flag source bridge was not installed")
    external = cast(_NativeLiftEngineBoundary8616, self)
    project = external.project
    ambient = _active_native_source.get()
    head = (ambient.function_address
            if ambient is not None and ambient.project is project else None)
    source = None if project is None else StatusFlagNativeSource8616(project, head)
    token = _active_native_source.set(source)
    try:
        before = status_flag_native_policy_key_8616(project, head)
        # Third-party angr boundary: optional engine cache stamp derives from
        # our sole policy owner; it is not a second evidence registry.
        previous = getattr(self, "_inertia_status_flag_policy_key_8616", None)  # Dynamic third-party angr boundary.
        if operator.ne(previous, before):
            external.clear_cache()
        external._inertia_status_flag_policy_key_8616 = before
        result = original(self, *args, **kwargs)
        after = status_flag_native_policy_key_8616(project, head)
        if after != before:
            external.clear_cache()
            external._inertia_status_flag_policy_key_8616 = after
        return result
    finally:
        _active_native_source.reset(token)


@cython.ccall
def _install_native_source_bridge_8616() -> None:
    """Install one task-local ownership bridge on the third-party lift boundary."""
    from angr.engines import UberEngine

    global _native_lift_vex_8616
    if _native_lift_vex_8616 is None:
        _native_lift_vex_8616 = UberEngine.lift_vex
        UberEngine.lift_vex = _source_bound_lift_vex_8616


@contextmanager
def status_flag_native_source_scope_8616(
    project: object, function_address: cython.longlong,
) -> Iterator[None]:
    """Bind one native import source and restore it even on exceptional exits.

    Active-policy imports freshly invalidate the native engine cache;
    request-local IR keys alone cannot invalidate angr's retained VEX blocks.
    """
    current = StatusFlagNativeSource8616(project, function_address)
    policy_active = _active_session.get() is not None
    token = _active_native_source.set(current)
    if policy_active and not _clear_lift_cache_8616(project):
        _active_native_source.reset(token)
        raise PipelineHardError(
            "native flag-policy cache invalidation failed",
            layer="ir:status_flag_lift_context", function_addr=function_address,
        )
    try:
        yield
    finally:
        _active_native_source.reset(token)
        if policy_active and not _clear_lift_cache_8616(project):
            raise PipelineHardError(
                "native flag-policy cache restoration failed",
                layer="ir:status_flag_lift_context", function_addr=function_address,
            )


def _suppression_candidates_8616(
    projection: StatusFlagFunctionProjection8616,
) -> tuple[StatusFlagLiftCandidate8616, ...]:
    """Intersect supported dead bits across every CFG use of one address."""
    written: object
    address: object
    decision: object
    decisions: object
    decisions_by_address = defaultdict(list)
    for decision in projection.liveness.decisions:
        decisions_by_address[decision.instruction_address].append(decision)
    candidates: list[StatusFlagLiftCandidate8616] = []
    for address, decisions in decisions_by_address.items():
        written_masks = {decision.written for decision in iter(decisions)}
        if len(written_masks) != 1 or not all(decision.suppression_supported for decision in iter(decisions)):
            continue
        written = next(iter(written_masks))
        dead_writes = written
        for decision in decisions:
            dead_writes &= decision.dead_writes
        if int(dead_writes) != 0:
            candidates.append(StatusFlagLiftCandidate8616(address, written, dead_writes))
    return tuple(sorted(candidates))


def _packed_preservation_addresses_8616(
    projection: StatusFlagFunctionProjection8616,
) -> frozenset[cython.longlong]:
    """Return address-unambiguous flag writers that read no status input."""
    decision: object
    decisions_by_address = defaultdict(list)
    for decision in projection.liveness.decisions:
        decisions_by_address[decision.instruction_address].append(decision)
    return frozenset(
        address
        for address, decisions in builtins.iter(decisions_by_address.items())
        if all(
            decision.suppression_supported and int(decision.written) != 0
            for decision in iter(decisions)
        )
    )


@cython.ccall
def _function_address_8616(function: object) -> cython.longlong:
    """Read one exact third-party function address or return an inert identity."""
    try:
        return int(cast(_FunctionBoundary8616, function).addr)
    except (AttributeError, TypeError, ValueError):
        return -1


@cython.ccall
def _is_x86_16_project_8616(project: object) -> cython.bint:
    """Return whether this third-party project uses the custom 16-bit frontend."""
    try:
        return cast(_ProjectBoundary8616, project).arch.name == "86_16"
    except (AttributeError, TypeError, ValueError):
        return False


@cython.ccall
def _clear_lift_cache_8616(project: object) -> cython.bint:
    """Invalidate third-party VEX caches before publishing new lift evidence."""
    try:
        cast(_ProjectBoundary8616, project).factory.default_engine.clear_cache()
    except (AttributeError, TypeError, ValueError):
        return False
    return True


@cython.ccall
def _original_linear_delta_8616(project: object) -> cython.longlong:
    """Return the explicit slice-to-original address delta, or zero."""
    try:
        delta = cast(_ProjectBoundary8616, project)._inertia_original_linear_delta
    except (AttributeError, TypeError, ValueError):
        return 0
    return delta if isinstance(delta, int) else 0


@cython.ccall
def _publish_stats_8616(function: object, session: StatusFlagLiftSession8616) -> None:
    """Attach finalized counters without shrinking prior function evidence.

    Retry and fallback analyses may relift a strict subset of the same function.
    Such a narrower projection cannot replace already-published instruction
    coverage because downstream lowering runs after the active lift context.
    """
    previous: object
    from .status_flag_lift_codec import encode_status_flag_lift_artifact_8616

    try:
        info = cast(_FunctionBoundary8616, function).info
    except AttributeError:
        return
    if isinstance(info, MutableMapping):
        info["status_flag_lift_stats_8616"] = session.stats.to_dict()
        artifact = session.artifact
        previous = published_status_flag_lift_artifact_8616(function)
        if (
            previous is not None
            and operator.eq(previous.function_address, artifact.function_address)
            and previous.packed_preservation_addresses.issuperset(
                artifact.packed_preservation_addresses
            )
        ):
            artifact = replace(previous, callee_effects=artifact.callee_effects)
        info["status_flag_lift_artifact_8616"] = encode_status_flag_lift_artifact_8616(
            artifact
        )


@cython.ccall
def published_status_flag_lift_artifact_8616(
    function: object,
) -> StatusFlagLiftArtifact8616 | None:
    """Return finalized function-owned lift evidence outside the active context."""
    from .status_flag_lift_codec import decode_status_flag_lift_artifact_8616

    try:
        info = cast(_FunctionBoundary8616, function).info
    except AttributeError:
        return None
    return decode_status_flag_lift_artifact_8616(info.get("status_flag_lift_artifact_8616"))


@contextmanager
def active_status_flag_lift_context_8616(
    project: object,
    function: object,
) -> Iterator[StatusFlagLiftSession8616]:
    """Build once, reuse nested same-function publication, and close once."""
    active_session: object
    _install_native_source_bridge_8616()
    function_address = _function_address_8616(function)
    active_session = _active_session.get()
    if active_session is not None:
        if (operator.ne(active_session.function_address, function_address)
                or active_session.source_project is not project):
            raise PipelineHardError(
                "nested status-flag lift context changed function identity",
                layer="ir:status_flag_lift_context",
                function_addr=function_address,
                details={"active_function_addr": active_session.function_address},
            )
        yield active_session
        return
    if not _is_x86_16_project_8616(project):
        yield StatusFlagLiftSession8616(function_address, ())
        return
    from .status_flag_cfg_projection import build_status_flag_function_projection_8616

    try:
        projection = build_status_flag_function_projection_8616(project, function)
    except (AttributeError, KeyError, TypeError, ValueError):
        session = StatusFlagLiftSession8616(function_address, (), projection_failure_count=1)
        yield session
        session.finalize()
        _publish_stats_8616(function, session)
        return

    candidates = _suppression_candidates_8616(projection)
    if not _clear_lift_cache_8616(project):
        session = StatusFlagLiftSession8616(function_address, (), projection_failure_count=1)
        yield session
        session.finalize()
        _publish_stats_8616(function, session)
        return

    session = StatusFlagLiftSession8616(
        function_address,
        candidates,
        _packed_preservation_addresses_8616(projection),
        original_linear_delta=_original_linear_delta_8616(project),
        callee_effects=projection.callee_effects,
        source_project=project,
        owned_instruction_addresses=frozenset(
            instruction.address for block in iter(projection.blocks)
            for instruction in iter(block.instructions)
        ),
    )
    token = _active_session.set(session)
    source_token = _active_native_source.set(StatusFlagNativeSource8616(project, function_address))
    completed = False
    try:
        yield session
        completed = True
    finally:
        _active_native_source.reset(source_token)
        _active_session.reset(token)
        _clear_lift_cache_8616(project)
    if completed:
        session.finalize()
        _publish_stats_8616(function, session)


@contextmanager
def architectural_status_flag_replay_8616() -> Iterator[cython.bint]:
    """Temporarily replay native provenance without function-CFG flag omission.

    Raw IR can predate the active optimized lift. Its statement/temporary
    coordinates must be checked against that architectural view as well.
    Yield whether an active context was suspended, so a caller can avoid a
    duplicate replay when no alternate view exists. Restore the exact task-local
    session on every exit; no liveness evidence or counters are discarded.
    """
    session: object
    session = _active_session.get()
    if (session is not None and session.source_project is not None
            and not _clear_lift_cache_8616(session.source_project)):
        raise PipelineHardError(
            "architectural flag replay cache invalidation failed",
            layer="ir:status_flag_lift_context", function_addr=session.function_address,
        )
    token = _active_session.set(None)
    try:
        yield session is not None
    finally:
        _active_session.reset(token)
        if (session is not None and session.source_project is not None
                and not _clear_lift_cache_8616(session.source_project)):
            raise PipelineHardError(
                "architectural flag replay cache restoration failed",
                layer="ir:status_flag_lift_context", function_addr=session.function_address,
            )


@contextmanager
def published_status_flag_lift_replay_8616(
    project: object,
    function_address: cython.longlong,
) -> Iterator[cython.bint]:
    """Replay one function's published flag policy for a native re-derivation.

    An artifact lifted inside the function's lift context omits the finalized
    session's CFG-proven dead status-flag writes; outside that context the
    authoritative importer re-derives the architectural view and the two never
    compare equal. This scope reinstates exactly the published candidates — no
    projection is rebuilt, nothing is republished and no consumption is
    required — so a consumer replaying that artifact's native twin does so
    under the policy it was lifted in. The owned-address gate is the published
    candidate and packed-preservation addresses, which is everywhere the
    published session could ever suppress. Yields whether a policy was
    installed; an active session yields ``False`` rather than nesting a
    changed function identity.
    """
    artifact: object
    session: StatusFlagLiftSession8616
    owned: frozenset[cython.longlong]
    if _active_session.get() is not None or not _is_x86_16_project_8616(project):
        yield False
        return
    resolution = resolve_status_flag_lift_artifact_8616(project, function_address)
    if (
        resolution is None
        or resolution.source is not StatusFlagLiftArtifactSource8616.PUBLISHED
        or not resolution.artifact.candidates
    ):
        yield False
        return
    artifact = resolution.artifact
    if not _clear_lift_cache_8616(project):
        raise PipelineHardError(
            "published flag-policy replay cache invalidation failed",
            layer="ir:status_flag_lift_context", function_addr=function_address,
        )
    owned = frozenset(
        candidate.instruction_address for candidate in iter(artifact.candidates)
    ) | frozenset(artifact.packed_preservation_addresses)
    session = StatusFlagLiftSession8616(
        function_address,
        artifact.candidates,
        frozenset(artifact.packed_preservation_addresses),
        original_linear_delta=artifact.original_linear_delta,
        callee_effects=artifact.callee_effects,
        source_project=project,
        owned_instruction_addresses=owned,
    )
    token = _active_session.set(session)
    source_token = _active_native_source.set(
        StatusFlagNativeSource8616(project, function_address)
    )
    try:
        yield True
    finally:
        _active_native_source.reset(source_token)
        _active_session.reset(token)
        if not _clear_lift_cache_8616(project):
            raise PipelineHardError(
                "published flag-policy replay cache restoration failed",
                layer="ir:status_flag_lift_context", function_addr=function_address,
            )


@cython.ccall
def cfg_status_flag_dead_write_mask_8616(
    instruction_address: cython.longlong,
    written: StatusFlag8616,
) -> StatusFlag8616 | None:
    """Return an active CFG proof's dead subset, or ``None`` without a proof."""
    session: object
    source: object
    session = _active_session.get()
    source = _active_native_source.get()
    if (session is None or source is None or source.project is not session.source_project
            or operator.ne(source.function_address, session.function_address)):
        return None
    owned = session.owned_instruction_addresses
    if (instruction_address not in owned
            and instruction_address + session.original_linear_delta not in owned):
        return None
    return session.dead_write_mask(instruction_address, written)


@cython.ccall
def active_status_flag_lift_artifact_8616(
    function_address: cython.longlong,
) -> StatusFlagLiftArtifact8616 | None:
    """Return exact task-local lift evidence for the active function only."""
    session: object
    session = _active_session.get()
    if session is None or operator.ne(session.function_address, function_address):
        return None
    return session.artifact


@cython.ccall
def resolve_status_flag_lift_artifact_8616(
    project: object,
    function_address: cython.longlong,
) -> ResolvedStatusFlagLiftArtifact8616 | None:
    """Resolve active evidence first, then the finalized function-owned artifact."""
    artifact: object
    function: object
    session: object
    session = _active_session.get()
    artifact = (active_status_flag_lift_artifact_8616(function_address)
                if session is not None and session.source_project is project else None)
    if artifact is not None:
        return ResolvedStatusFlagLiftArtifact8616(
            artifact,
            StatusFlagLiftArtifactSource8616.ACTIVE,
        )
    try:
        function = cast(_ArtifactProjectBoundary8616, project).kb.functions.function(
            addr=function_address,
            create=False,
        )
    except (AttributeError, KeyError, TypeError, ValueError):
        return None
    if function is None:
        return None
    artifact = published_status_flag_lift_artifact_8616(function)
    if artifact is None:
        return None
    return ResolvedStatusFlagLiftArtifact8616(
        artifact,
        StatusFlagLiftArtifactSource8616.PUBLISHED,
    )


__all__ = [
    "ResolvedStatusFlagLiftArtifact8616",
    "StatusFlagLiftArtifact8616",
    "StatusFlagLiftArtifactSource8616",
    "StatusFlagLiftCandidate8616",
    "StatusFlagLiftSession8616",
    "active_status_flag_lift_artifact_8616",
    "active_status_flag_lift_context_8616",
    "architectural_status_flag_replay_8616",
    "cfg_status_flag_dead_write_mask_8616",
    "published_status_flag_lift_artifact_8616",
    "published_status_flag_lift_replay_8616",
    "resolve_status_flag_lift_artifact_8616",
]
