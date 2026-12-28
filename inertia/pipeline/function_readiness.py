# cython: language_level=3, infer_types=True
"""Six-stage function evidence readiness governance.

Layer: Pipeline governance.
Responsibility: consumes the IR-owned function lifecycle, checks dependent-stage
invalidation, and reports typed verdicts to the same owner real consumers consult. Readiness
is evidence currency: a stage is CURRENT only while its recorded evidence stays
bound to the live source generation and to the upstream evidence inputs it was
recorded against. Absent evidence is UNTTRACKED — independent producer routes
keep their own proofs; this owner never guesses unsupported functions valid and
never fabricates readiness. Provably dead evidence is STALE and consumers must
refuse it.

Do not recover semantic facts here. Do not perform IR, alias, widening,
lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting
work here.
Owns runtime ordering, invariant checks, hard failures, and final emission gates
Do not recover semantic facts or perform IR, alias, widening, lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting work here
"""

from __future__ import annotations

import builtins
import dataclasses
import hashlib
import json
import operator
import typing
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import field
from enum import Enum
from os import getpid
from typing import Protocol, cast

import cython

from inertia.ir.core import IRCallStackEffect8616, IRValue
from inertia.ir.function_artifact import IRFunctionArtifact
from inertia.ir.function_ir_registry import registered_function_ir_artifact_8616
from inertia.ir.function_lifecycle import (
    FunctionStageEvidence8616,
    FunctionStageFailure8616,
    FunctionStageInput8616,
    FunctionStageReadiness8616,
    FunctionStageRefusalCause8616,
    FunctionStageVerdict8616,
    existing_function_lifecycle_state_8616,
    function_lifecycle_state_8616,
    function_stage_outputs_digest_8616,
)
from inertia.ir.function_readiness_contracts import (
    FUNCTION_LIFECYCLE_STAGES_8616,
    FunctionLifecycleStage8616,
    FunctionSourceRevision8616,
    function_artifact_body_digest_8616,
    observed_function_source_revision_8616,
    reobserve_function_source_revision_8616,
    requires_function_source_observation_8616,
)
from inertia.ir.function_ssa_registry import (
    FunctionSSAArtifactFailure8616,
    registered_function_ssa_artifact_8616,
)
from inertia.ir.source_graph_binding import (
    SourceGraphSerializationError8616,
    canonical_call_stack_effect_8616,
)
from inertia.ir.ssa_function import SSAFunctionArtifact
from inertia.pipeline.structured_ast_output import (
    StructuredASTPublication8616,
    StructuredASTPublicationOwnership8616,
    observe_structured_ast_output_8616,
    publish_structured_ast_output_8616,
)

from .errors import PipelineHardError

KeyT = typing.TypeVar("KeyT")

__all__ = [
    "assert_function_ast_consumer_ready_8616",
    "assert_function_stage_ready_8616",
    "drop_function_stage_evidence_8616",
    "function_render_required_stage_8616",
    "function_rewrite_production_scope_8616",
    "function_stage_evidence_map_8616",
    "function_stage_readiness_8616",
    "function_structuring_production_scope_8616",
    "handoff_function_ast_to_rewrite_8616",
    "record_function_ast_stage_evidence_8616",
    "record_function_rewrite_completion_8616",
    "record_function_stage_evidence_8616",
]


@cython.dataclasses.dataclass()
class _EvidenceFingerprintWalk8616:
    """Track active paths and memoized content within one observation only.

    Object identities detect cycles and shared references; they never enter the
    emitted fingerprint. Retained objects prevent identity reuse during a walk.
    No memo survives a new observation of potentially mutable evidence.
    """

    active: object = field(default_factory=set)
    memo: object = field(default_factory=dict)
    outputs: object = field(default_factory=dict)


@cython.ccall
def _scalar_fingerprint_8616(value: object) -> object:
    """Encode plain scalar leaves while retaining enum type identity separately."""
    if isinstance(value, Enum):
        return None
    if value is None or isinstance(value, (bool, int, float, str, bytes)):
        return f"atom:{value!r}"
    return None


def _sequence_fingerprint_8616(
    values: Iterable[object], walk: _EvidenceFingerprintWalk8616, *, unordered: cython.bint,
) -> object:
    """Encode complete ordered or unordered container contents."""
    parts = tuple(_structural_fingerprint_8616(item, walk) for item in iter(values))
    if any(part is None for part in iter(parts)):
        return None
    complete = cast(tuple[str, ...], parts)
    if unordered:
        return "set:{" + ",".join(sorted(complete)) + "}"
    return "seq:(" + ",".join(complete) + ")"


@cython.ccall
def _compound_fingerprint_8616(value: object, walk: _EvidenceFingerprintWalk8616) -> object:
    """Dispatch structured evidence without treating implementation identity as content."""
    snapshot: object
    if isinstance(value, StructuredASTPublication8616):
        snapshot = value.current_snapshot()
        return None if snapshot is None else f"structured_ast:{snapshot.function_addr}:{snapshot.digest}"
    if isinstance(value, (IRFunctionArtifact, SSAFunctionArtifact, IRValue, IRCallStackEffect8616, Enum)):
        return _typed_evidence_fingerprint_8616(value, walk)
    if isinstance(value, (tuple, list)):
        return _sequence_fingerprint_8616(value, walk, unordered=False)
    if isinstance(value, (set, frozenset)):
        return _sequence_fingerprint_8616(value, walk, unordered=True)
    if isinstance(value, Mapping):
        return _mapping_fingerprint_8616(value, walk)
    return _members_fingerprint_8616(value, walk)


@cython.ccall
def _typed_evidence_fingerprint_8616(
    value: IRFunctionArtifact | SSAFunctionArtifact | IRValue | IRCallStackEffect8616 | Enum,
    walk: _EvidenceFingerprintWalk8616,
) -> object:
    """Use owned body and enum encodings without traversing implementation state."""
    digest: object
    payload: object
    if isinstance(value, IRCallStackEffect8616):
        try:
            encoded = canonical_call_stack_effect_8616(value)
        except SourceGraphSerializationError8616:
            return None
        return f"call_stack_effect:{encoded}"
    if isinstance(value, (IRFunctionArtifact, SSAFunctionArtifact)):
        digest = function_artifact_body_digest_8616(value)
        return None if digest is None else f"ir:{type(value).__qualname__}:{digest}"
    if isinstance(value, IRValue):
        try:
            encoded = json.dumps(value.to_dict(), sort_keys=True, allow_nan=False)
        except (TypeError, ValueError):
            return None
        return "value:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    payload = _structural_fingerprint_8616(value.value, walk)
    if payload is None:
        return None
    kind = type(value)
    return f"enum:{kind.__module__}.{kind.__qualname__}:{value.name}:{payload}"


def _mapping_fingerprint_8616(
    value: Mapping[KeyT, object], walk: _EvidenceFingerprintWalk8616,
) -> object:
    """Encode every mapping key and value with deterministic ordering."""
    item_fp: object
    key_fp: object
    item: object
    key: object
    parts: list[tuple[str, str]] = []
    for key, item in value.items():
        key_fp = _structural_fingerprint_8616(key, walk)
        item_fp = _structural_fingerprint_8616(item, walk)
        if key_fp is None or item_fp is None:
            return None
        parts.append((key_fp, item_fp))
    return "map:{" + ",".join(sorted(f"{key}={item}" for key, item in iter(parts))) + "}"


@cython.ccall
def _structural_fingerprint_8616(
    value: object, walk: _EvidenceFingerprintWalk8616 | None = None,
) -> object:
    """Encode evidence content, refusing cycles without truncating finite provenance."""
    cached: object
    scalar: object
    scalar = _scalar_fingerprint_8616(value)
    if scalar is not None:
        return scalar
    state = _EvidenceFingerprintWalk8616() if walk is None else walk
    marker = id(value)
    cached = state.memo.get(marker)
    if cached is not None:
        return cached[1]
    if marker in state.active:
        return None
    state.active.add(marker)
    try:
        encoded = _compound_fingerprint_8616(value, state)
    finally:
        state.active.remove(marker)
    state.memo[marker] = (value, encoded)
    return encoded


class _SlottedEvidenceType8616(Protocol):
    """Describe slot declarations supplied by native codegen evidence types."""

    __slots__: object


@cython.ccall
def _slotted_evidence_members_8616(value: object) -> object:
    """Collect native carrier slots, including their inherited declarations."""
    name: object
    owner: object
    members: dict[str, object] = {}
    for owner in type(value).__mro__:
        try:
            slots = cast(_SlottedEvidenceType8616, owner).__slots__
        except AttributeError:
            continue
        names = (slots,) if isinstance(slots, str) else slots
        for name in names:
            if name in {"__dict__", "__weakref__"}:
                continue
            try:
                # Dynamic codegen/plugin boundary: carriers declare field names at runtime.
                members[name] = getattr(value, name)
            except AttributeError:
                continue
    if not members and dataclasses.is_dataclass(value) and not isinstance(value, type):
        # Cython dataclasses expose generated descriptors without Python slots.
        for descriptor in dataclasses.fields(value):
            try:
                members[descriptor.name] = getattr(value, descriptor.name)
            except AttributeError:
                return {}
    return members


@cython.ccall
def _members_fingerprint_8616(value: object, walk: _EvidenceFingerprintWalk8616) -> object:
    """Fingerprint dynamic boundary members without counting an artificial mapping level."""
    encoded: object
    try:
        members = dict(vars(value))
    except TypeError:
        members = _slotted_evidence_members_8616(value)
    if not members:
        return None
    encoded = _mapping_fingerprint_8616(members, walk)
    if encoded is None:
        return None
    return f"obj:{type(value).__qualname__}:[{encoded}]"


@cython.ccall
def _evidence_fingerprint_8616(
    value: object, walk: _EvidenceFingerprintWalk8616 | None = None,
) -> object:
    """Observe each live output once within one caller-owned observation."""
    cached: object
    state = _EvidenceFingerprintWalk8616() if walk is None else walk
    marker = id(value)
    cached = state.outputs.get(marker)
    if cached is not None:
        return cached[1]
    fingerprint = _encode_evidence_fingerprint_8616(value, state)
    state.outputs[marker] = (value, fingerprint)
    return fingerprint


@cython.ccall
def _encode_evidence_fingerprint_8616(
    value: object, walk: _EvidenceFingerprintWalk8616,
) -> object:
    """Fingerprint the content of one real evidence object, never its identity.

    Owned IR/SSA artifacts are immutable published records and contribute
    their identity-bound canonical body digest — the owned encoding the same
    encoder gives a nested artifact — so recording and every later live
    observation share one scheme without re-serializing a whole artifact per
    read. An undigestable body is a typed non-result and falls through to
    the generic projection below. Other owned contracts contribute their
    ``to_dict`` projection; mutable third-party objects contribute a deep
    structural encoding of their field values, so in-place mutation is
    visible. Unsupported evidence yields ``None`` — a typed non-result,
    never a guessed fingerprint.
    """
    structural: object
    to_dict: object
    owned: object
    if isinstance(value, StructuredASTPublication8616):
        # Diagnostics describe the receipt; only the version contract observes
        # the live output. Never fingerprint its diagnostic serialization.
        structural = _structural_fingerprint_8616(value, walk)
        return None if structural is None else hashlib.sha256(structural.encode("utf-8")).hexdigest()
    if isinstance(value, (IRFunctionArtifact, SSAFunctionArtifact)):
        owned = _typed_evidence_fingerprint_8616(value, walk)
        if owned is not None:
            return owned
    to_dict = getattr(value, "to_dict", None)  # Dynamic third-party boundary.
    if callable(to_dict):
        try:
            payload = to_dict()
            if isinstance(payload, dict):
                payload = dict(payload)
                payload.pop("source_revision", None)
                payload.pop("lifecycle_stage", None)
                payload.pop("lifecycle", None)
            encoded = json.dumps(payload, sort_keys=True, allow_nan=False)
        except (AttributeError, TypeError, ValueError):
            encoded = ""
        if encoded:
            return "dict:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    structural = _structural_fingerprint_8616(value, walk)
    if structural is None:
        return None
    return hashlib.sha256(structural.encode("utf-8")).hexdigest()


@cython.ccall
def _current_function_source_revision_8616(
    project: object,
    function_addr: cython.longlong,
) -> FunctionSourceRevision8616 | None:
    """Resolve one coherent live source scope from the authoritative IR bodies."""
    raw = registered_function_ir_artifact_8616(project, function_addr)
    ssa = registered_function_ssa_artifact_8616(project, function_addr)
    return _registered_bodies_source_revision_8616(
        project, function_addr, (raw.artifact, ssa.artifact)
    )


def _registered_bodies_source_revision_8616(
    project: object,
    function_addr: cython.longlong,
    bodies: object,
) -> FunctionSourceRevision8616 | None:
    """Reobserve coherent source scopes from bodies resolved in this observation."""
    revisions = tuple(
        artifact.source_revision
        for artifact in iter(bodies)
        if artifact is not None and artifact.source_revision is not None
    )
    if not revisions:
        return observed_function_source_revision_8616(project, function_addr)
    source = revisions[0]
    if any(revision != source for revision in iter(revisions[1:])):
        return None
    return reobserve_function_source_revision_8616(project, source)


def record_function_stage_evidence_8616(
    project: object,
    function_addr: cython.longlong,
    stage: FunctionLifecycleStage8616,
    *,
    producer: object,
    source_revision: FunctionSourceRevision8616 | None = None,
    upstream: Iterable[tuple[FunctionLifecycleStage8616, object]] = (),
    outputs: Iterable[object] = (),
) -> FunctionStageEvidence8616:
    """Record that one stage consumed bound inputs and produced typed evidence.

    ``source_revision=None`` records an unverifiable environment honestly; the
    revision defaults to the current observation when omitted. ``upstream``
    pairs each consumed input with the lifecycle stage that produced it;
    ``outputs`` are the actual evidence objects this stage produced, so later
    replacement of those objects invalidates every recorded dependent.
    """
    declared: object
    fingerprint: object
    input_stage: object
    item: object
    if stage not in FUNCTION_LIFECYCLE_STAGES_8616:
        raise TypeError(f"unknown function lifecycle stage: {stage!r}")
    state = function_lifecycle_state_8616(project, function_addr)
    evidence_map = state.publications
    if source_revision is None:
        source_revision = _current_function_source_revision_8616(project, function_addr)
    output_items = tuple(outputs)
    output_fingerprints = tuple(
        fingerprint
        for item in iter(output_items)
        if (fingerprint := _evidence_fingerprint_8616(item)) is not None
    )
    unsupported = operator.ne(len(output_fingerprints), len(output_items))
    # Every recorded earlier stage is a bound input: its aggregate output
    # fingerprint is captured, so replacing or dropping that evidence
    # invalidates this record even under an unchanged source generation.
    inputs: dict[FunctionLifecycleStage8616, FunctionStageInput8616] = {
        prior: FunctionStageInput8616(prior, prior_evidence.outputs_digest)
        for prior, prior_evidence in builtins.iter(evidence_map.items())
        if prior in FUNCTION_LIFECYCLE_STAGES_8616
        and FUNCTION_LIFECYCLE_STAGES_8616.index(prior)
        < FUNCTION_LIFECYCLE_STAGES_8616.index(stage)
    }
    for input_stage, item in upstream:
        fingerprint = _evidence_fingerprint_8616(item)
        if fingerprint is None:
            unsupported = True
            continue
        declared = inputs.get(input_stage)
        if declared is None:
            inputs[input_stage] = FunctionStageInput8616(
                input_stage, "", (fingerprint,)
            )
        else:
            inputs[input_stage] = FunctionStageInput8616(
                input_stage, declared.digest, tuple(declared.items) + (fingerprint,)
            )
    evidence = FunctionStageEvidence8616(
        stage=stage,
        source_revision=source_revision,
        outputs=() if unsupported else output_fingerprints,
        inputs=tuple(inputs.values()),
        producer=producer,
        live_outputs=output_items,
        failure=(FunctionStageFailure8616.EVIDENCE_NOT_REPRESENTABLE if unsupported else None),
        ast_outputs=tuple(item for item in iter(output_items) if isinstance(item, StructuredASTPublication8616)),
    )
    state.record(evidence)
    return evidence


@cython.ccall
def record_function_ast_stage_evidence_8616(
    project: object,
    function_addr: cython.longlong,
    stage: FunctionLifecycleStage8616,
    codegen: object,
    *,
    producer: object,
    outputs: Iterable[object] = (),
) -> FunctionStageEvidence8616:
    """Publish the actual final AST version with its producer's other evidence."""
    snapshot: object
    if stage not in {FunctionLifecycleStage8616.STRUCTURING, FunctionLifecycleStage8616.REWRITE}:
        raise ValueError("only Structuring and Rewrite publish structured AST versions")
    publication = publish_structured_ast_output_8616(codegen)
    snapshot = publication.observation.snapshot
    if snapshot is not None and operator.ne(snapshot.function_addr, function_addr):
        raise PipelineHardError(
            "AST publication belongs to another function",
            layer=producer,
            function_addr=function_addr,
            details={"observed_function_addr": snapshot.function_addr},
        )
    return record_function_stage_evidence_8616(
        project, function_addr, stage, producer=producer,
        outputs=(publication, ) + tuple(outputs),
    )


def handoff_function_ast_to_rewrite_8616(
    project: object, function_addr: cython.longlong, codegen: object,
) -> None:
    """Validate the actual Structuring output before Rewrite takes ownership."""
    evidence: object
    failure: object
    assert_function_stage_ready_8616(
        project, function_addr, FunctionLifecycleStage8616.STRUCTURING,
        layer="postprocess_codegen:structuring_handoff",
    )
    if not requires_function_source_observation_8616(project):
        return
    evidence = function_stage_evidence_map_8616(project, function_addr).get(
        FunctionLifecycleStage8616.STRUCTURING,
    )
    publications = () if evidence is None else tuple(
        item for item in iter(evidence.live_outputs) if isinstance(item, StructuredASTPublication8616)
    )
    if len(publications) != 1:
        raise PipelineHardError(
            "Structuring did not publish one actual AST output",
            layer="postprocess_codegen:structuring_handoff",
            function_addr=function_addr,
            details={"failure": FunctionStageFailure8616.AST_PUBLICATION_UNAVAILABLE.value},
        )
    failure = publications[0].handoff_to_rewrite(codegen)
    if failure is not None:
        refusal = FunctionStageReadiness8616(
            function_addr, FunctionLifecycleStage8616.REWRITE,
            FunctionStageVerdict8616.UNKNOWN_REFUSE,
            blocking_stage=FunctionLifecycleStage8616.STRUCTURING,
            failure=FunctionStageFailure8616.AST_HANDOFF_REFUSED,
        )
        _observe_function_readiness_8616(project, refusal)
        raise PipelineHardError(
            "Structuring AST handoff refused",
            layer="postprocess_codegen:structuring_handoff",
            function_addr=function_addr,
            details={
                "failure": FunctionStageFailure8616.AST_HANDOFF_REFUSED.value,
                "ast_failure": failure.value,
            },
        )
    drop_function_stage_evidence_8616(project, function_addr, FunctionLifecycleStage8616.REWRITE)


@cython.ccall
def drop_function_stage_evidence_8616(
    project: object,
    function_addr: cython.longlong,
    stage: FunctionLifecycleStage8616 | None = None,
) -> None:
    """Drop recorded evidence for one stage, or all stages when omitted.

    Dropping earlier-stage evidence changes every dependent's upstream digest,
    which revokes their CURRENT verdict without deleting their records.
    """
    state: object
    state = existing_function_lifecycle_state_8616(project, function_addr)
    if state is not None:
        state.drop(stage)


@cython.ccall
def function_stage_evidence_map_8616(
    project: object,
    function_addr: cython.longlong,
) -> Mapping[FunctionLifecycleStage8616, FunctionStageEvidence8616]:
    """Return a read-only view of recorded stage evidence for one function."""
    state: object
    state = existing_function_lifecycle_state_8616(project, function_addr)
    return {} if state is None else dict(state.publications)


@cython.ccall
def _live_fingerprints_8616(
    evidence: FunctionStageEvidence8616,
    walk: _EvidenceFingerprintWalk8616 | None = None,
) -> object:
    """Re-fingerprint recorded live outputs to catch in-place mutation."""
    fingerprint: object
    item: object
    debug: cython.bint = __debug__ and bool(__import__("os").environ.get("INERTIA_DEBUG_TIMING"))
    item_started: cython.double = 0.0
    state = _EvidenceFingerprintWalk8616() if walk is None else walk
    live: list[str] = []
    for item in evidence.live_outputs:
        if debug:
            import time

            item_started = time.perf_counter()
        fingerprint = _evidence_fingerprint_8616(item, state)
        if debug:
            import sys
            import time

            print(
                f"[ready-dbg] stage={evidence.stage} item={type(item).__name__}"
                f" ({time.perf_counter() - item_started:.3f}s)",
                file=sys.stderr, flush=True,
            )
        if fingerprint is None:
            return None
        live.append(fingerprint)
    return tuple(live)


@cython.dataclasses.dataclass()
class _StageOutputObservation8616:
    """Share one output snapshot across dependencies in one readiness call."""

    walk: _EvidenceFingerprintWalk8616 = field(default_factory=_EvidenceFingerprintWalk8616)
    outputs: object = field(default_factory=dict)

    @cython.ccall
    def observe(self, evidence: FunctionStageEvidence8616) -> object:
        """Observe shared bodies once; retain no state for the next admission."""
        if evidence.stage not in self.outputs:
            self.outputs[evidence.stage] = _live_fingerprints_8616(evidence, self.walk)
        return self.outputs[evidence.stage]


def _ir_authority_alive_8616(
    bodies: object,
    items: Iterable[str],
    walk: _EvidenceFingerprintWalk8616,
) -> cython.bint:
    """Match declared IR inputs against bodies resolved in this observation.

    The registered IR/SSA artifacts are the real IR-stage evidence; no
    synthetic ledger record is required for them. Each body is fingerprinted
    by the one generic evidence walk that also records declared inputs: the
    two sides must share a single scheme, or every recorded IR input would
    compare stale. That one encoder gives an artifact its owned canonical
    body digest on both sides; a digest composed anywhere else is a foreign
    projection and never matches a recorded item.
    """
    artifact: object
    fingerprint: object
    authority: list[str] = []
    for artifact in bodies:
        if artifact is None:
            continue
        fingerprint = _evidence_fingerprint_8616(artifact, walk)
        if fingerprint is not None:
            authority.append(fingerprint)
    return bool(authority) and all(item in authority for item in iter(items))


@dataclasses.dataclass(frozen=True, )
class _PriorBlock8616:
    """One dead prior-stage outcome for the readiness loop."""

    verdict: FunctionStageVerdict8616
    failure: FunctionStageFailure8616 | None
    cause: FunctionStageRefusalCause8616 | None = None


@cython.ccall
def _failed_record_cause_8616(
    evidence: FunctionStageEvidence8616,
) -> FunctionStageRefusalCause8616 | None:
    """Describe the AST publications of a record whose evidence cannot be observed."""
    projections: list[dict[str, object]] = []
    item: object
    if not evidence.ast_outputs:
        return None
    for item in builtins.iter(evidence.ast_outputs):
        projections.append(cast(dict[str, object], item.to_dict()))
    return FunctionStageRefusalCause8616(
        evidence.producer,
        evidence.failure,
        tuple(projections),
    )


@cython.ccall
def _prior_evidence_block_8616(
    evidence: FunctionStageEvidence8616,
    prior: FunctionLifecycleStage8616,
    current: object,
    input_alive: Callable[[FunctionStageInput8616], cython.bint],
    observe_outputs: Callable[[FunctionStageEvidence8616], tuple[str, ...] | None],
) -> _PriorBlock8616 | None:
    """Evaluate one recorded prior stage; ``None`` means it stays alive.

    Unverifiable source binding is UNKNOWN_REFUSE; a lost live observation is
    SOURCE_UNAVAILABLE; a changed generation, mutated live output, or dead
    upstream input is STALE. ``input_alive`` verifies each declared upstream
    binding against the producer's live fingerprints.
    """
    live: object
    declared: object
    if evidence.source_revision is None:
        return _PriorBlock8616(FunctionStageVerdict8616.UNKNOWN_REFUSE, None)
    if current is None:
        return _PriorBlock8616(
            FunctionStageVerdict8616.UNKNOWN_REFUSE,
            FunctionStageFailure8616.SOURCE_UNAVAILABLE,
        )
    if operator.ne(evidence.source_revision, current):
        return _PriorBlock8616(
            FunctionStageVerdict8616.STALE,
            FunctionStageFailure8616.SOURCE_REVISION_CHANGED,
        )
    if evidence.failure is not None:
        return _PriorBlock8616(
            FunctionStageVerdict8616.UNKNOWN_REFUSE, evidence.failure, _failed_record_cause_8616(evidence),
        )
    live = observe_outputs(evidence)
    if live is None:
        return _PriorBlock8616(
            FunctionStageVerdict8616.UNKNOWN_REFUSE,
            FunctionStageFailure8616.EVIDENCE_NOT_REPRESENTABLE,
            _failed_record_cause_8616(evidence),
        )
    if operator.ne(live, evidence.outputs):
        return _PriorBlock8616(
            FunctionStageVerdict8616.STALE,
            FunctionStageFailure8616.UPSTREAM_EVIDENCE_CHANGED,
        )
    for declared in evidence.inputs:
        if not input_alive(declared):
            return _PriorBlock8616(
                FunctionStageVerdict8616.STALE,
                FunctionStageFailure8616.UPSTREAM_EVIDENCE_CHANGED,
            )
    return None


def _unrecorded_stage_readiness_8616(
    project: object,
    function_addr: cython.longlong,
    stage: FunctionLifecycleStage8616,
    current: object,
    bodies: object,
) -> FunctionStageReadiness8616:
    """Recognize actual IR authorities without inventing later producers.

    Two honest IR authorities exist for an unrecorded stage: the published
    registry artifacts, and the declared-entry lane's retained proven
    pipeline — the byte-bound raw bundle of a scope-proved declared entry,
    retained on the project without publication (the registry stays
    untouched for that lane by pinned contract). An unproved declared entry
    retains nothing and grants nothing here.
    """
    if stage is not FunctionLifecycleStage8616.IR:
        return FunctionStageReadiness8616(
            function_addr, stage, FunctionStageVerdict8616.UNTRACKED,
        )
    if current is not None and any(artifact is not None for artifact in iter(bodies)):
        return FunctionStageReadiness8616(
            function_addr, stage, FunctionStageVerdict8616.CURRENT,
        )
    if _declared_intake_ir_authority_8616(project, function_addr):
        return FunctionStageReadiness8616(
            function_addr, stage, FunctionStageVerdict8616.CURRENT,
        )
    return FunctionStageReadiness8616(
        function_addr, stage, FunctionStageVerdict8616.UNTRACKED,
    )


def _declared_intake_ir_authority_8616(project: object, function_addr: cython.longlong) -> bool:
    """Whether a retained proven declared pipeline owns this function's IR.

    The retained intake is process-local typed state set by the declared
    entry pipeline owner at preparation time; only the proven variant is
    retained, and its bundle must bind the exact function address through
    the authenticated raw artifact. This is recognition of retained
    authority, never a publication or a minted scope.
    """
    intake = getattr(project, "_inertia_declared_entry_intake_8616", None)
    if type(intake) is not dict:
        return False
    entry = intake.get(function_addr)
    if entry is None:
        return False
    from inertia.ir.declared_entry_pipeline import DeclaredEntryPipeline8616

    bundle = getattr(entry, "bundle", None)
    artifact = getattr(bundle, "artifact", None)
    return (
        type(entry) is DeclaredEntryPipeline8616
        and getattr(artifact, "function_addr", None) == function_addr
    )


def _evaluate_function_stage_readiness_8616(
    project: object,
    function_addr: cython.longlong,
    stage: FunctionLifecycleStage8616,
    checked: dict[FunctionLifecycleStage8616, FunctionStageEvidence8616],
) -> FunctionStageReadiness8616:
    """Evaluate one stage's readiness from recorded evidence only.

    STALE wins over everything: the first stage in canonical order whose
    recorded evidence is dead blocks every dependent stage. A stage with no
    recorded evidence is UNTTRACKED — never promoted, never refused.
    """
    blocked: object
    evidence: object
    own: object
    prior: object
    evidence_map = function_stage_evidence_map_8616(project, function_addr)
    # The SSA registry binding is the authoritative IR-stage evidence: its
    # typed stale refusal invalidates every recorded dependent stage.
    ssa_resolution = registered_function_ssa_artifact_8616(project, function_addr)
    if ssa_resolution.failure is FunctionSSAArtifactFailure8616.SOURCE_REVISION_CHANGED:
        return FunctionStageReadiness8616(
            function_addr,
            stage,
            FunctionStageVerdict8616.STALE,
            blocking_stage=FunctionLifecycleStage8616.IR,
            failure=FunctionStageFailure8616.SOURCE_REVISION_CHANGED,
        )
    raw_resolution = registered_function_ir_artifact_8616(project, function_addr)
    bodies = (raw_resolution.artifact, ssa_resolution.artifact)
    current = _registered_bodies_source_revision_8616(project, function_addr, bodies)
    target_index = FUNCTION_LIFECYCLE_STAGES_8616.index(stage)
    observation = _StageOutputObservation8616()

    def _input_stage_alive_8616(
        declared: FunctionStageInput8616,
    ) -> cython.bint:
        """Verify one declared upstream binding against live producer truth."""
        input_evidence: object
        live_fingerprints: object
        input_evidence = evidence_map.get(declared.stage)
        live_fingerprints = (
            None
            if input_evidence is None
            else observation.observe(input_evidence)
        )
        if (
            input_evidence is None
            and declared.stage is FunctionLifecycleStage8616.IR
        ):
            return _ir_authority_alive_8616(bodies, declared.items, observation.walk)
        if input_evidence is None or live_fingerprints is None:
            return False
        if declared.digest and operator.ne(declared.digest, function_stage_outputs_digest_8616(
            live_fingerprints
        )):
            return False
        return all(item in live_fingerprints for item in iter(declared.items))

    for prior in FUNCTION_LIFECYCLE_STAGES_8616[: target_index + 1]:
        evidence = evidence_map.get(prior)
        if evidence is None:
            continue
        blocked = _prior_evidence_block_8616(
            evidence, prior, current, _input_stage_alive_8616, observation.observe
        )
        if blocked is not None:
            return FunctionStageReadiness8616(
                function_addr,
                stage,
                blocked.verdict,
                blocking_stage=prior,
                failure=blocked.failure,
                cause=blocked.cause,
            )
        checked[prior] = evidence
    own = evidence_map.get(stage)
    if own is None:
        return _unrecorded_stage_readiness_8616(project, function_addr, stage, current, bodies)
    return FunctionStageReadiness8616(
        function_addr,
        stage,
        FunctionStageVerdict8616.CURRENT,
    )


@cython.ccall
def _observe_function_readiness_8616(project: object, readiness: FunctionStageReadiness8616) -> None:
    """Transport checked currency or refusal into the canonical function state."""
    state: object
    state = existing_function_lifecycle_state_8616(project, readiness.function_addr)
    if state is not None:
        state.observe(readiness)


@cython.ccall
def function_stage_readiness_8616(
    project: object, function_addr: cython.longlong, stage: FunctionLifecycleStage8616,
) -> FunctionStageReadiness8616:
    """Observe producer currency; diagnostics alone cannot promote native maturity."""
    return _checked_stage_readiness_8616(project, function_addr, stage, {})


@cython.ccall
def _checked_stage_readiness_8616(
    project: object,
    function_addr: cython.longlong,
    stage: FunctionLifecycleStage8616,
    checked: dict[FunctionLifecycleStage8616, FunctionStageEvidence8616],
) -> FunctionStageReadiness8616:
    """Keep verified producer identities local to one observation."""
    from inertia.ir.call_stack_coordinates import call_stack_coordinate_observation_scope_8616

    # The same call can appear in distinct semantic and alias projections.
    # Observe once per readiness decision, before any lifecycle update.
    with call_stack_coordinate_observation_scope_8616():
        readiness = _evaluate_function_stage_readiness_8616(project, function_addr, stage, checked)
    if readiness.verdict is not FunctionStageVerdict8616.CURRENT:
        _observe_function_readiness_8616(project, readiness)
    return readiness


def _native_ast_publication_failure_8616(
    project: object,
    function_addr: cython.longlong,
    required: FunctionLifecycleStage8616,
    target: FunctionLifecycleStage8616,
) -> FunctionStageFailure8616 | None:
    """Require one correctly bound AST version and the producer/consumer handoff."""
    evidence: object
    snapshot: object
    evidence = function_stage_evidence_map_8616(project, function_addr).get(required)
    publications = () if evidence is None else tuple(
        item for item in iter(evidence.live_outputs) if isinstance(item, StructuredASTPublication8616)
    )
    if len(publications) != 1:
        return FunctionStageFailure8616.AST_PUBLICATION_UNAVAILABLE
    publication = publications[0]
    snapshot = publication.observation.snapshot
    if snapshot is None or operator.ne(snapshot.function_addr, function_addr):
        return FunctionStageFailure8616.AST_PUBLICATION_UNAVAILABLE
    if (
        required is FunctionLifecycleStage8616.REWRITE
        and publication.ownership is not StructuredASTPublicationOwnership8616.LIVE
    ):
        return FunctionStageFailure8616.AST_PUBLICATION_UNAVAILABLE
    if (
        target is FunctionLifecycleStage8616.REWRITE
        and required is FunctionLifecycleStage8616.STRUCTURING
        and publication.ownership is not StructuredASTPublicationOwnership8616.HANDED_TO_REWRITE
    ):
        return FunctionStageFailure8616.AST_HANDOFF_REFUSED
    return None


@cython.ccall
def _native_stage_admission_8616(
    project: object,
    function_addr: cython.longlong,
    stage: FunctionLifecycleStage8616,
) -> FunctionStageReadiness8616:
    """Require completed native producers in the canonical dependency order."""
    failure: object
    required: object
    checked: dict[FunctionLifecycleStage8616, FunctionStageEvidence8616] = {}
    target = _checked_stage_readiness_8616(project, function_addr, stage, checked)
    if target.verdict is FunctionStageVerdict8616.STALE:
        return target
    target_index = FUNCTION_LIFECYCLE_STAGES_8616.index(stage)
    for required in FUNCTION_LIFECYCLE_STAGES_8616[: target_index + 1]:
        # A successful target walk already checked every recorded producer.
        # Unrecorded authorities and replaced publications need their own read.
        evidence = checked.get(required)
        if (
            target.verdict is FunctionStageVerdict8616.CURRENT
            and evidence is not None
            and function_stage_evidence_map_8616(project, function_addr).get(required) is evidence
        ):
            readiness = FunctionStageReadiness8616(function_addr, required, FunctionStageVerdict8616.CURRENT)
        else:
            readiness = function_stage_readiness_8616(project, function_addr, required)
        if readiness.verdict is FunctionStageVerdict8616.UNTRACKED:
            return FunctionStageReadiness8616(
                function_addr, stage, FunctionStageVerdict8616.UNKNOWN_REFUSE,
                blocking_stage=required,
                failure=FunctionStageFailure8616.STAGE_NOT_PRODUCED,
            )
        if readiness.verdict is not FunctionStageVerdict8616.CURRENT:
            return FunctionStageReadiness8616(
                function_addr, stage, readiness.verdict,
                blocking_stage=readiness.blocking_stage or required,
                failure=readiness.failure,
                cause=readiness.cause,
            )
        if required in {FunctionLifecycleStage8616.STRUCTURING, FunctionLifecycleStage8616.REWRITE}:
            failure = _native_ast_publication_failure_8616(project, function_addr, required, stage)
            if failure is not None:
                return FunctionStageReadiness8616(
                    function_addr, stage, FunctionStageVerdict8616.UNKNOWN_REFUSE,
                    blocking_stage=required, failure=failure,
                )
        _observe_function_readiness_8616(project, readiness)
    # Check again after lifecycle updates and AST handoffs. Never reuse
    # the initial fingerprints to authorize the consumer.
    return function_stage_readiness_8616(project, function_addr, stage)


def assert_function_ast_consumer_ready_8616(
    project: object,
    function_addr: cython.longlong,
    stage: FunctionLifecycleStage8616,
    codegen: object,
    *,
    layer: object,
) -> FunctionStageReadiness8616:
    """Check producer currency and the actual AST this consumer will use."""
    readiness = assert_function_stage_ready_8616(project, function_addr, stage, layer=layer)
    if not requires_function_source_observation_8616(project) or stage not in {
        FunctionLifecycleStage8616.STRUCTURING, FunctionLifecycleStage8616.REWRITE,
    }:
        return readiness
    evidence = function_stage_evidence_map_8616(project, function_addr)[stage]
    publications = tuple(
        item for item in iter(evidence.live_outputs) if isinstance(item, StructuredASTPublication8616)
    )
    # Native admission above requires exactly one actual AST publication.
    publication = publications[0]
    current = observe_structured_ast_output_8616(codegen)
    if not current.complete or operator.ne(current.snapshot, publication.observation.snapshot):
        refusal = FunctionStageReadiness8616(
            function_addr, stage, FunctionStageVerdict8616.UNKNOWN_REFUSE,
            blocking_stage=stage, failure=FunctionStageFailure8616.AST_CONSUMER_CHANGED,
        )
        _observe_function_readiness_8616(project, refusal)
        raise PipelineHardError(
            "consumer AST differs from the published function output",
            layer=layer,
            function_addr=function_addr,
            details={
                "failure": FunctionStageFailure8616.AST_CONSUMER_CHANGED.value,
                "stage": stage.value,
                "ast_failure": None if current.failure is None else current.failure.value,
            },
        )
    return readiness


@cython.ccall
def _refusal_details_8616(project: object, readiness: FunctionStageReadiness8616) -> dict[str, object]:
    """Serialize a refusal and name the declared-entry non-proof behind a missing IR stage.

    A function whose declared entry proof produced no scope keeps no IR
    evidence. The failure diagnostics contract reads the selector
    obligations, the call preservations, their callees and the exhausted
    budgets at the top level of the details, so the retained non-proof is
    projected there. It explains the refusal and grants nothing.
    """
    details: dict[str, object] = dict(readiness.to_dict())
    non_proof: object
    if (
        readiness.failure is FunctionStageFailure8616.STAGE_NOT_PRODUCED
        and readiness.blocking_stage is FunctionLifecycleStage8616.IR
    ):
        from inertia.ir.declared_entry_pipeline import declared_entry_non_proof_8616

        non_proof = declared_entry_non_proof_8616(project, readiness.function_addr)
        if non_proof is not None:
            details.update(non_proof.to_dict())
    return details


@cython.ccall
def assert_function_stage_ready_8616(
    project: object,
    function_addr: cython.longlong,
    stage: FunctionLifecycleStage8616,
    *,
    layer: object,
) -> FunctionStageReadiness8616:
    """Require native stage producers; preserve independent model obligations.

    Native projects must have every prerequisite and the consumed stage
    completed. Model-only clients retain their independent proof paths, while
    stale or unverifiable recorded evidence refuses in every scope.
    """
    readiness = (
        _native_stage_admission_8616(project, function_addr, stage)
        if requires_function_source_observation_8616(project)
        else function_stage_readiness_8616(project, function_addr, stage)
    )
    _observe_function_readiness_8616(project, readiness)
    if readiness.verdict in {
        FunctionStageVerdict8616.STALE,
        FunctionStageVerdict8616.UNKNOWN_REFUSE,
    }:
        raise PipelineHardError(
            f"function {function_addr:#x} {stage.value} consumption refused: "
            f"{readiness.blocking_stage} evidence is {readiness.verdict.value}",
            layer=layer,
            function_addr=function_addr,
            details=_refusal_details_8616(project, readiness),
        )
    return readiness


@dataclasses.dataclass(frozen=True, )
class _RewriteCompletionRequest8616:
    """Retain one producer's completion evidence until its actual output exists."""

    producer: object
    outputs: object


@cython.dataclasses.dataclass()
class _FunctionProductionScope8616:
    """Temporary, process-local authority to render one producer's pending AST."""

    project: object
    function_addr: cython.longlong
    codegen: object
    source_evidence: FunctionStageEvidence8616 | None
    input_stage: FunctionLifecycleStage8616
    process_id: cython.longlong
    active: cython.bint = True
    completion: _RewriteCompletionRequest8616 | None = None


class _RewriteFunctionAddress8616(Protocol):
    """Third-party generated function coordinate used by the rendering boundary."""

    addr: cython.longlong


class _RewriteFunctionCodegen8616(Protocol):
    """Third-party generator surface needed to match an active producer."""

    cfunc: _RewriteFunctionAddress8616


_ACTIVE_FUNCTION_PRODUCTION_8616: ContextVar[_FunctionProductionScope8616 | None] = ContextVar(
    "inertia_active_function_production_8616", default=None,
)


@cython.ccall
def record_function_rewrite_completion_8616(
    project: object, function_addr: cython.longlong, codegen: object, *,
    producer: object, outputs: Iterable[object] = (),
) -> None:
    """Record standalone output or defer it until the matching producer finishes.

    The active Rewrite producer still owns naming, regeneration and final
    validation after its inner cleanup completes. Its output cannot be consumed
    until normal scope exit rechecks the consumed input and snapshots the final
    AST. An exception discards the request. A foreign, inherited, inactive or
    duplicate completion request is an API error, never publication authority.
    """
    scope: object
    scope = _ACTIVE_FUNCTION_PRODUCTION_8616.get()
    if scope is None:
        record_function_ast_stage_evidence_8616(
            project, function_addr, FunctionLifecycleStage8616.REWRITE, codegen,
            producer=producer, outputs=outputs,
        )
        return
    if (
        not scope.active or operator.ne(scope.process_id, getpid())
        or scope.project is not project or operator.ne(scope.function_addr, function_addr)
        or scope.codegen is not codegen
    ):
        raise ValueError("Rewrite completion does not belong to the active producer")
    if scope.input_stage is not FunctionLifecycleStage8616.STRUCTURING:
        raise ValueError("Rewrite completion requires a Rewrite production scope")
    if scope.completion is not None:
        raise ValueError("Rewrite producer already requested completion")
    scope.completion = _RewriteCompletionRequest8616(producer, tuple(outputs))


@cython.ccall
def _commit_function_rewrite_completion_8616(scope: _FunctionProductionScope8616) -> None:
    """Seal requested output only while its identical consumed input is current."""
    current: object
    request: object
    request = scope.completion
    if request is None:
        return
    if not scope.active or operator.ne(scope.process_id, getpid()):
        raise ValueError("Rewrite completion requires its live producing process")
    current = function_stage_evidence_map_8616(scope.project, scope.function_addr).get(scope.input_stage)
    if current is not scope.source_evidence:
        raise PipelineHardError(
            "Rewrite consumed input was replaced before completion",
            layer="pipeline_contract:rewrite_completion", function_addr=scope.function_addr,
            details={"failure": FunctionStageFailure8616.UPSTREAM_EVIDENCE_CHANGED.value,
                     "blocking_stage": scope.input_stage.value},
        )
    assert_function_stage_ready_8616(
        scope.project, scope.function_addr, scope.input_stage,
        layer="pipeline_contract:rewrite_completion",
    )
    record_function_ast_stage_evidence_8616(
        scope.project, scope.function_addr, FunctionLifecycleStage8616.REWRITE, scope.codegen,
        producer=request.producer, outputs=request.outputs,
    )


@contextmanager
def function_rewrite_production_scope_8616(
    project: object, function_addr: cython.longlong, codegen: object,
) -> Iterator[None]:
    """Own pending Rewrite output after a checked Structuring handoff.

    Internal rendering consumes the completed input stage while this producer
    is running. An explicit completion request publishes its actual final AST
    only after successful scope exit and a fresh input check. No request or an
    exception publishes nothing. Closing revokes copied contexts as well as
    restoring any enclosing producer; publication supplies no semantic verdict.
    Final consumers still require the actual completed Rewrite publication.
    """
    evidence: object
    handoff_function_ast_to_rewrite_8616(project, function_addr, codegen)
    evidence = function_stage_evidence_map_8616(project, function_addr).get(
        FunctionLifecycleStage8616.STRUCTURING,
    )
    scope = _FunctionProductionScope8616(
        project, function_addr, codegen, evidence, FunctionLifecycleStage8616.STRUCTURING, getpid(),
    )
    token = _ACTIVE_FUNCTION_PRODUCTION_8616.set(scope)
    try:
        yield
        _commit_function_rewrite_completion_8616(scope)
    finally:
        scope.active = False
        scope.completion = None
        _ACTIVE_FUNCTION_PRODUCTION_8616.reset(token)


@contextmanager
def function_structuring_production_scope_8616(
    project: object, function_addr: cython.longlong, codegen: object,
) -> Iterator[None]:
    """Render pending Structuring output from the exact checked Types input.

    This lease grants no completed Structuring or Rewrite evidence. It expires
    on exit and rejects replaced input evidence, foreign generators and forks.
    """
    evidence: object
    assert_function_stage_ready_8616(
        project, function_addr, FunctionLifecycleStage8616.TYPES,
        layer="pipeline_contract:structuring_internal_render",
    )
    evidence = function_stage_evidence_map_8616(project, function_addr).get(
        FunctionLifecycleStage8616.TYPES,
    )
    scope = _FunctionProductionScope8616(
        project, function_addr, codegen, evidence, FunctionLifecycleStage8616.TYPES, getpid(),
    )
    token = _ACTIVE_FUNCTION_PRODUCTION_8616.set(scope)
    try:
        yield
    finally:
        scope.active = False
        _ACTIVE_FUNCTION_PRODUCTION_8616.reset(token)


@cython.ccall
def function_render_required_stage_8616(
    project: object, codegen: object,
) -> FunctionLifecycleStage8616:
    """Select checked input only for an exact live producer's internal rendering.

    Foreign generators, changed input versions, expired or inherited process
    contexts and final rendering all retain the full Rewrite requirement.
    """
    current: object
    scope: object
    scope = _ACTIVE_FUNCTION_PRODUCTION_8616.get()
    if (
        scope is None or not scope.active or operator.ne(scope.process_id, getpid())
        or scope.project is not project or scope.codegen is not codegen
    ):
        return FunctionLifecycleStage8616.REWRITE
    try:
        addr = cast(_RewriteFunctionCodegen8616, codegen).cfunc.addr
    except AttributeError:
        return FunctionLifecycleStage8616.REWRITE
    if operator.ne(addr, scope.function_addr):
        return FunctionLifecycleStage8616.REWRITE
    current = function_stage_evidence_map_8616(project, addr).get(
        scope.input_stage,
    )
    if current is not scope.source_evidence:
        return FunctionLifecycleStage8616.REWRITE
    assert_function_stage_ready_8616(
        project, addr, scope.input_stage,
        layer="pipeline_contract:producer_internal_render",
    )
    # The retained producer input describes consumed evidence. Rendering
    # the producer's pending AST checks Types contracts without comparing that
    # changing output to the immutable input snapshot; the full input prefix
    # has just been checked above.
    return FunctionLifecycleStage8616.TYPES
