# cython: language_level=3, infer_types=True
"""Layer: Helper boundary.

Responsibility: bridge recovered storage-object evidence into segmented object-lowering facts.
Forbidden: allowing object lowering when segmented evidence records a refusal.
Dynamic boundary: project and codegen objects are angr/plugin-owned carriers
whose optional Inertia metadata may be absent in earlier pipeline modes.

Package ownership contract (canonical inertia/lowering package):
Layer: Types/Lowering.
Consumes alias, widening, and typed facts.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations

import builtins
import dataclasses
from collections.abc import Callable
from typing import cast

import cython

from inertia.lowering.access_profiles import build_access_trait_evidence_profiles
from inertia.lowering.object_lowering import BaseKey, _build_stable_access_object_hints
from inertia.lowering.storage_objects import (
    EvidenceProfiles,
    StableHints,
    StorageObjectArtifact,
    StorageObjectRecord,
    StorageObjectRefusal,
    build_storage_object_artifact,
)

__all__ = (
    "SegmentedStorageFact",
    "StorageObjectBridge",
    "StorageObjectBridgeFact",
    "load_storage_object_bridge",
)


@dataclasses.dataclass(frozen=True, )
class SegmentedStorageFact:
    """Segmented-memory permission fact for one storage-object base."""

    segment_register: str | None
    classification: str
    associated_space: str | None
    allow_linear_lowering: cython.bint
    allow_object_lowering: cython.bint
    reason: str

    def refusal_reason(self) -> str | None:
        """Return the refusal reason when object lowering is not allowed."""
        if self.allow_object_lowering:
            return None
        return self.reason


@dataclasses.dataclass(frozen=True, )
class StorageObjectBridgeFact:
    """Storage-object fact enriched with segmented-memory lowering permission."""

    base_key: BaseKey
    object_kind: str
    candidate_offsets: tuple[int, ...]
    primary_member_offset: int | None
    segmented_memory: SegmentedStorageFact


@dataclasses.dataclass(frozen=True, )
class StorageObjectBridge:
    """Bridge artifact exposing object-lowering facts grouped by base key."""

    artifact: StorageObjectArtifact
    facts_by_base: dict[BaseKey, StorageObjectBridgeFact]
    member_facts: dict[BaseKey, StorageObjectBridgeFact]
    array_facts: dict[BaseKey, StorageObjectBridgeFact]
    refusal_facts: dict[BaseKey, StorageObjectRefusal]

    def stats(self) -> dict[str, cython.longlong]:
        """Return deterministic bridge counters for diagnostics and tests."""
        return {
            "record_count": len(self.artifact.records),
            "member_fact_count": len(self.member_facts),
            "array_fact_count": len(self.array_facts),
            "refusal_fact_count": len(self.refusal_facts),
        }

    def allows_object_lowering(self, base_key: BaseKey) -> cython.bint:
        """Return whether segmented evidence permits object lowering for a base."""
        fact: object
        fact = self.facts_by_base.get(base_key)
        return bool(fact is not None and fact.segmented_memory.allow_object_lowering)

    def lowering_refusal_reason(self, base_key: BaseKey) -> str | None:
        """Return the segmented or storage-object refusal reason for a base."""
        fact: object
        refusal: object
        fact = self.facts_by_base.get(base_key)
        if fact is None:
            refusal = self.refusal_facts.get(base_key)
            return None if refusal is None else refusal.reason
        return fact.segmented_memory.refusal_reason()


@cython.ccall
def _segment_register_for_base_key(base_key: BaseKey) -> str | None:
    if not base_key:
        return None
    head = base_key[0]
    if isinstance(head, str):
        lowered = head.lower()
        if lowered in {"cs", "ds", "es", "ss"}:
            return lowered.upper()
        if lowered == "stack":
            return "SS"
    return None


@cython.ccall
def _segmented_fact_for_base_key(
    base_key: BaseKey,
    lowering_by_segment: dict[str, dict[str, object]] | None,
) -> SegmentedStorageFact:
    associated_space: object
    classification: object
    reason: object
    segment_register: object
    segment_register = _segment_register_for_base_key(base_key)
    if segment_register is None:
        return SegmentedStorageFact(
            segment_register=None,
            classification="unknown",
            associated_space=None,
            allow_linear_lowering=False,
            allow_object_lowering=False,
            reason="no_segment_context",
        )
    lowering = {} if lowering_by_segment is None else lowering_by_segment.get(segment_register, {})
    if not isinstance(lowering, dict):
        lowering = {}
    classification = lowering.get("classification")
    associated_space = lowering.get("associated_space")
    reason = lowering.get("reason")
    return SegmentedStorageFact(
        segment_register=segment_register,
        classification=classification if isinstance(classification, str) else "unknown",
        associated_space=associated_space if isinstance(associated_space, str) else None,
        allow_linear_lowering=bool(lowering.get("allow_linear_lowering", False)),
        allow_object_lowering=bool(lowering.get("allow_object_lowering", False)),
        reason=reason if isinstance(reason, str) and reason else "missing_segment_summary",
    )


@cython.ccall
def _fact_from_record(
    record: StorageObjectRecord,
    lowering_by_segment: dict[str, dict[str, object]] | None,
) -> StorageObjectBridgeFact:
    return StorageObjectBridgeFact(
        base_key=record.base_key,
        object_kind=record.object_kind,
        candidate_offsets=record.candidate_offsets,
        primary_member_offset=record.primary_member_offset(),
        segmented_memory=_segmented_fact_for_base_key(record.base_key, lowering_by_segment),
    )


@cython.ccall
def _artifact_to_bridge(
    artifact: StorageObjectArtifact,
    lowering_by_segment: dict[str, dict[str, object]] | None,
) -> StorageObjectBridge | None:
    facts_by_base = {
        base_key: _fact_from_record(record, lowering_by_segment) for base_key, record in builtins.iter(artifact.records.items())
    }
    refusal_facts = dict(artifact.refusals)
    if not facts_by_base and not refusal_facts:
        return None
    member_facts = {base_key: fact for base_key, fact in builtins.iter(facts_by_base.items()) if fact.object_kind == "member"}
    array_facts = {base_key: fact for base_key, fact in builtins.iter(facts_by_base.items()) if fact.object_kind == "array"}
    return StorageObjectBridge(
        artifact=artifact,
        facts_by_base=facts_by_base,
        member_facts=member_facts,
        array_facts=array_facts,
        refusal_facts=refusal_facts,
    )


@cython.ccall
def _build_storage_object_hints(
    traits: dict[str, dict[BaseKey, object]],
) -> StableHints:
    return cast(
        StableHints,
        _build_stable_access_object_hints(
            traits,
            build_access_trait_evidence_profiles=build_access_trait_evidence_profiles,
        ),
    )


@cython.ccall
def load_storage_object_bridge(
    project: object,
    function_addr: int | None,
    *,
    codegen: object | None = None,
    build_access_trait_evidence_profiles: Callable[
        [dict[str, dict[BaseKey, object]]], EvidenceProfiles
    ] = build_access_trait_evidence_profiles,
    build_stable_access_object_hints: Callable[
        [dict[str, dict[BaseKey, object]]], StableHints
    ] = _build_storage_object_hints,
) -> StorageObjectBridge | None:
    """Load facts from optional third-party project/codegen dynamic-boundary metadata."""
    lowering: object
    traits: object
    traits_cache: object
    if function_addr is None:
        return None
    traits_cache = getattr(project, "_inertia_access_traits", None)
    if not isinstance(traits_cache, dict):
        return None
    traits = traits_cache.get(function_addr)
    if not isinstance(traits, dict):
        return None
    artifact = build_storage_object_artifact(
        traits,
        build_access_trait_evidence_profiles=build_access_trait_evidence_profiles,
        build_stable_access_object_hints=build_stable_access_object_hints,
    )
    lowering_by_segment = None
    if codegen is not None:
        lowering = getattr(codegen, "_inertia_segmented_memory_lowering", None)
        if isinstance(lowering, dict):
            lowering_by_segment = lowering
    return _artifact_to_bridge(artifact, lowering_by_segment)
