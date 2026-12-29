# cython: language_level=3, infer_types=True
"""Typed contracts and boundary adapters shared by the real-mode linear lowering parts.

Layer: Types/Lowering.
Responsibility: own the dataclass and enum vocabulary of the linear stack/global lowering (access shapes,
direct global/stack update facts, move facts and inventories, prune and replay records), the
dynamic-boundary adapters and the module logger.
One compilation unit of the former ``real_mode_linear`` monolith; the facade
``inertia.lowering.real_mode_linear`` re-exports every name.
Consumes alias, widening, and typed facts by translating proven segment:offset
carriers into stack/global lowering inputs.
Do not recover semantics from COD, source, assembly, or rendered C text.
Dynamic boundary: attribute access in this legacy module is limited to angr
structured-C and codegen compatibility objects; avoidable owned-contract
getattr/setattr is cleanup debt and must be removed when touching nearby code.
"""

from __future__ import annotations

import dataclasses
import logging
import operator
import typing
from collections.abc import Callable, Iterable, Mapping
from enum import Enum
from typing import Any, Protocol, cast

import cython

from inertia.pipeline.contracts import SemanticLaneState
from inertia.semantics.call_contracts import RuntimeCallReturnContract8616

from .physical_registers import physical_register_offset_8616

AngrProjectValue = typing.TypeAliasType("AngrProjectValue", Any)


StructuredCodegenValue = typing.TypeAliasType("StructuredCodegenValue", Any)


StructuredAstValue = typing.TypeAliasType("StructuredAstValue", Any)


@dataclasses.dataclass(frozen=True, )
class _BpMemoryOperandOffsetCache8616:
    """Cache immutable BP-relative disassembly facts for one function context."""

    code_function_identity: cython.longlong
    function_identities: object
    offsets: object


@cython.ccall
def _boundary_tuple_8616(value: StructuredAstValue) -> tuple[StructuredAstValue, ...]:
    """Convert a dynamic angr/codegen iterable to a tuple without changing semantics."""
    return tuple(cast(Iterable[StructuredAstValue], value))


@cython.ccall
def _boundary_list_8616(value: StructuredAstValue) -> list[StructuredAstValue]:
    """Convert a dynamic angr/codegen iterable to a list without changing semantics."""
    return list(cast(Iterable[StructuredAstValue], value))


@cython.ccall
def _boundary_set_8616(value: StructuredAstValue) -> set[StructuredAstValue]:
    """Convert a dynamic angr/codegen iterable to a set without changing semantics."""
    return set(cast(Iterable[StructuredAstValue], value))


_SEGMENT_REGISTER_NAMES_8616 = {"cs", "ds", "es", "ss"}


log: logging.Logger = logging.getLogger("inertia.lowering.real_mode_linear")


@cython.ccall
def _stat_counter_8616(stats: Mapping[str, StructuredAstValue], key: object) -> cython.longlong:
    """Return a non-throwing integer counter from lowering telemetry stats."""
    value: object
    value = stats.get(key, 0)
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return 0
    return 0


def _record_semantic_lane_8616(
    codegen: StructuredAstValue,
    *,
    name: object,
    raw: cython.longlong,
    normalized: cython.longlong,
    classified: cython.longlong,
    materialized: cython.longlong,
    failures: cython.longlong,
) -> SemanticLaneState:
    """Record one semantic-lane counter snapshot on codegen."""
    lane = SemanticLaneState(
        name=name,
        raw=raw,
        normalized=normalized,
        classified=classified,
        materialized=materialized,
        failures=failures,
    )
    lanes = _boundary_tuple_8616(getattr(codegen, "_inertia_semantic_lanes_8616", ()) or ())
    filtered = tuple(existing for existing in iter(lanes) if operator.ne(existing.name, lane.name))
    codegen._inertia_semantic_lanes_8616 = (*filtered, lane)
    return lane


def _record_direct_stack_move_lanes_8616(
    codegen: StructuredAstValue,
    stats: Mapping[str, StructuredAstValue],
    *,
    prior_stats: Mapping[str, int] | None = None,
    current_raw_fact_count: int | None = None,
) -> None:
    """Record the current direct stack MOV pass without historical failures."""

    def _current_counter(name: object) -> cython.longlong:
        current = _stat_counter_8616(stats, name)
        if prior_stats is None:
            return current
        return max(current - prior_stats.get(name, 0), 0)

    raw = (
        max(current_raw_fact_count, 0)
        if current_raw_fact_count is not None
        else _current_counter("raw_fact_count")
    )
    classified = _current_counter("classified_fact_count")
    materialized = _current_counter("materialized_count") + _current_counter(
        "already_materialized_count"
    )
    failures = _current_counter("failure_count")
    lane = _record_semantic_lane_8616(
        codegen,
        name="direct_stack_mov",
        raw=raw,
        normalized=raw,
        classified=classified,
        materialized=materialized,
        failures=failures,
    )
    codegen._inertia_direct_stack_mov_lane_8616 = lane


@cython.ccall
def _record_direct_stack_update_lane_8616(codegen: StructuredAstValue, stats: Mapping[str, StructuredAstValue]) -> None:
    """Record direct stack update evidence counters as a semantic lane."""
    raw = _stat_counter_8616(stats, "raw_fact_count")
    classified = _stat_counter_8616(stats, "classified_fact_count")
    materialized = _stat_counter_8616(stats, "materialized_count")
    failures = _stat_counter_8616(stats, "failure_count")
    refused = _stat_counter_8616(stats, "refused_count")
    already_present = max(0, classified - materialized - failures - refused)
    lane = _record_semantic_lane_8616(
        codegen,
        name="direct_stack_update",
        raw=raw,
        normalized=raw,
        classified=classified,
        materialized=materialized + already_present,
        failures=failures,
    )
    codegen._inertia_direct_stack_update_lane_8616 = lane


@cython.ccall
def _dirty_reg_offset_8616(dirty: StructuredAstValue) -> int | None:
    offset = physical_register_offset_8616(dirty)
    return offset if isinstance(offset, int) else None


@dataclasses.dataclass(frozen=True, )
class RealModeLinearStackAccess8616:
    """Stable SS stack access recovered from real-mode linear address math."""

    displacement: cython.longlong
    width: int | None
    entry_sp_offset: int | None = None


@dataclasses.dataclass(frozen=True, )
class RealModeIndexedStackAddress8616:
    """BP-indexed stack address recovered from binary memory-operand evidence."""

    base_displacement: cython.longlong
    residual_terms: object
    width: int | None


@dataclasses.dataclass(frozen=True, )
class RealModeLinearGlobalAddress8616:
    """Stable DS/ES address-valued expression recovered from real-mode linear math."""

    segment_name: object
    displacement: cython.longlong
    residual_terms: object
    width: int | None = None


@cython.ccall
def _record_real_mode_global_lowering_evidence_8616(
    codegen: StructuredCodegenValue,
    project: AngrProjectValue,
    access: RealModeLinearGlobalAddress8616,
) -> None:
    lowering: object
    owner: object
    previous: object
    stats: object
    segment_name = access.segment_name.lower()
    if segment_name not in {"ds", "es"}:
        return
    segment_key = segment_name.upper()
    for owner in (codegen, project):
        if owner is None:
            continue
        lowering = getattr(owner, "_inertia_segmented_memory_lowering", None)
        if not isinstance(lowering, dict):
            lowering = {}
            owner._inertia_segmented_memory_lowering = lowering
        previous = lowering.get(segment_key)
        entry = dict(previous) if isinstance(previous, dict) else {}
        entry.update(
            {
                "classification": entry.get("classification") or "materialized_global_access",
                "space": entry.get("space") or "data",
                "allow_linear_lowering": True,
                "allow_object_lowering": True,
                "reason": entry.get("reason") or "materialized DS/ES linear global access",
                "materialized_count": int(entry.get("materialized_count", 0) or 0) + 1,
            }
        )
        lowering[segment_key] = entry
    stats = getattr(codegen, "_inertia_real_mode_global_lowering_evidence", None)
    if not isinstance(stats, dict):
        stats = {"materialized_count": 0}
        codegen._inertia_real_mode_global_lowering_evidence = stats
    stats["materialized_count"] = int(stats.get("materialized_count", 0) or 0) + 1


@dataclasses.dataclass(frozen=True, )
class DirectGlobalUpdateFact8616:
    """Binary-proven direct no-base/no-index global INC/DEC side effect."""

    displacement: cython.longlong
    width: cython.longlong
    delta: cython.longlong
    ins_addr: cython.longlong


@dataclasses.dataclass(frozen=True, )
class ConsumedCallPushCarrierPrune8616:
    """Evidence census for impossible BP-local assignments tagged to consumed PUSH effects."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    preserved_live_definition_count: cython.longlong = 0
    liveness_refusal_count: cython.longlong = 0


@dataclasses.dataclass(frozen=True, )
class MaterializedCallPushReplay8616:
    """Evidence census for replaying exact callsite PUSH consumption."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    consumed_push_instruction_count: cython.longlong


@dataclasses.dataclass(frozen=True, )
class MaterializedCallCleanupReplay8616:
    """Evidence census for caller cleanup effects consumed by structured calls."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    consumed_cleanup_instruction_count: cython.longlong


@dataclasses.dataclass(frozen=True, )
class FramePrologueCarrierPrune8616:
    """Evidence census for source-invisible canonical BP-prologue assignments."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong


class _FramePrologueCarrierPruneOwner8616(Protocol):
    """Typed owned field for canonical frame-prologue cleanup evidence."""

    _inertia_frame_prologue_carrier_prune_8616: FramePrologueCarrierPrune8616


class DirectStackUpdateSourceKind8616(Enum):
    """Binary-proven source kind for a direct BP-relative stack arithmetic update."""

    IMMEDIATE = "immediate"
    STACK_SLOT = "stack_slot"
    INDEXED_POINTER = "indexed_pointer"


class DirectStackUpdateOp8616(Enum):
    """Binary-proven operation for a direct BP-relative stack update."""

    ARITHMETIC = "arithmetic"
    OR = "or"
    SHIFT_LEFT = "shift_left"
    SHIFT_RIGHT = "shift_right"


@dataclasses.dataclass(frozen=True, )
class DirectStackUpdateFact8616:
    """Binary-proven direct BP-relative stack arithmetic side effect."""

    offset: cython.longlong
    width: cython.longlong
    delta: cython.longlong
    ins_addr: cython.longlong
    source_kind: DirectStackUpdateSourceKind8616 = DirectStackUpdateSourceKind8616.IMMEDIATE
    source_value: int | None = 1
    source_offset: int | None = None
    operation: DirectStackUpdateOp8616 = DirectStackUpdateOp8616.ARITHMETIC
    source_base_offset: int | None = None
    source_index_offset: int | None = None
    source_index_scale: int | None = None


@dataclasses.dataclass(frozen=True, )
class DirectStackLoopIteratorMaterialization8616:
    """Result of binding one binary stack update to one structured loop iterator."""

    matched: cython.bint
    changed: cython.bint


class DirectStackMoveSourceKind8616(Enum):
    """Binary-proven source kind for a direct BP-relative stack MOV store."""

    IMMEDIATE = "immediate"
    STACK_SLOT = "stack_slot"
    STACK_SLOT_EXPR = "stack_slot_expr"
    STACK_SLOT_BINARY_EXPR = "stack_slot_binary_expr"
    STACK_AGGREGATE_ELEMENT = "stack_aggregate_element"
    GLOBAL_EXPR = "global_expr"
    GLOBAL_MINUS_STACK_SLOT = "global_minus_stack_slot"
    SEGMENTED_MEMORY = "segmented_memory"
    GLOBAL_MINUS_SEGMENTED_MEMORY = "global_minus_segmented_memory"
    SIGNED_IDIV_REMAINDER = "signed_idiv_remainder"
    ZERO_ARG_CALL_RETURN = "zero_arg_call_return"
    WIDE_CALL_RETURN_STACK_ARITH = "wide_call_return_stack_arith"


class DirectStackMoveExpressionOp8616(Enum):
    """Pure expression operation in a binary-proven stack MOV source."""

    ADD = "Add"
    SUB = "Sub"
    MOD = "Mod"
    SHL = "Shl"
    SIGNED_DIV2 = "Div"


class DirectStackRegisterValueKind8616(Enum):
    """Proven register-value provenance used while collecting stack MOV facts."""

    STACK_SLOT = "stack_slot"
    STACK_SLOT_EXPR = "stack_slot_expr"
    SEGMENTED_MEMORY = "segmented_memory"


class DirectStackFunctionTargetEvidence8616(Enum):
    """Evidence source for a near-code pointer used as a function pointer."""

    SYNTHETIC_GLOBAL = "synthetic_global"
    LABEL = "label"
    FUNCTION = "function"
    BINARY_CALL_FLOW = "binary_call_flow"


class DirectStackMoveArtifactReplacementKind8616(Enum):
    """How a structured-codegen artifact was matched to a binary stack-store fact."""

    EXACT_DESTINATION_STACK_SLOT = "exact_destination_stack_slot"
    UNIQUE_SIGNED_IDIV_STACK_ARTIFACT = "unique_signed_idiv_stack_artifact"


class DirectStackWriteClassification8616(Enum):
    """Binary provenance verdict for one tagged BP-relative C assignment."""

    EXACT_WRITE = "exact_write"
    PROVEN_NOT_WRITE = "proven_not_write"
    UNKNOWN = "unknown"


class DirectStackMoveFallbackDecision8616(Enum):
    """Whether a binary-proven stack move may use an unscoped insertion fallback."""

    SAFE_TO_INSERT = "safe_to_insert"
    REFUSE_STRUCTURED_CONTROL_SCOPE = "refuse_structured_control_scope"


class StructuredCIntrinsic8616(Enum):
    """Structured-codegen intrinsic helper identities consumed during lowering."""

    INSERT = "INSERT"


@dataclasses.dataclass(frozen=True, )
class DirectStackRegisterValue8616:
    """Small instruction-state fact for register values feeding BP stack stores."""

    kind: DirectStackRegisterValueKind8616
    stack_offset: int | None = None
    width: int | None = None
    source_op: DirectStackMoveExpressionOp8616 | None = None
    source_immediate: int | None = None
    segment_name: object = None
    displacement: int | None = None
    index_stack_offset: int | None = None
    index_shift: int | None = None
    access_width: int | None = None
    sign_extend: cython.bint = False


@dataclasses.dataclass(frozen=True, )
class DirectStackIndexFact8616:
    """Binary-proven logical stack index and its byte-address scale."""

    stack_offset: cython.longlong
    width: cython.longlong
    byte_scale: cython.longlong


@dataclasses.dataclass(frozen=True, )
class DirectStackIndexedLoadFact8616:
    """Binary-proven indexed load from a BP-relative stack aggregate."""

    base_offset: cython.longlong
    access_width: cython.longlong
    index: DirectStackIndexFact8616


class DirectGlobalUpdateMaterializationKind8616(Enum):
    """How a binary-proven direct global update was materialized in C."""

    REPLACED_TAGGED_ASSIGNMENT = "replace"
    INSERTED_IN_PROVEN_LOOP = "insert_in_proven_loop"
    INSERTED_BEFORE_NEXT_TAGGED_STATEMENT = "insert_before_next"
    INSERTED_AT_BODY_START = "insert_body_start"


class DirectGlobalLoopInsertionStatus8616(Enum):
    """Typed result for binary-proven direct-global loop placement."""

    NOT_APPLICABLE = "not_applicable"
    INSERTED = "inserted"
    REFUSED_UNPROVEN_NESTED_SCOPE = "refused_unproven_nested_scope"


@dataclasses.dataclass(frozen=True, )
class DirectStackMoveFact8616:
    """Binary-proven direct BP-relative stack MOV side effect."""

    dst_offset: cython.longlong
    width: cython.longlong
    source_kind: DirectStackMoveSourceKind8616
    ins_addr: cython.longlong
    source_value: int | None = None
    source_offset: int | None = None
    source_rhs_offset: int | None = None
    source_op: DirectStackMoveExpressionOp8616 | None = None
    source_immediate: int | None = None
    source_call_target: int | None = None
    source_call_name: object = None
    source_call_ins_addr: int | None = None
    source_call_return_contract: RuntimeCallReturnContract8616 | None = None
    source_low_arith_ins_addr: int | None = None
    source_high_arith_ins_addr: int | None = None
    dst_high_ins_addr: int | None = None
    source_segment_name: object = None
    source_global_displacement: int | None = None
    source_aggregate_base_offset: int | None = None
    source_displacement: int | None = None
    source_index_offset: int | None = None
    source_index_shift: int | None = None
    source_index_byte_scale: cython.longlong = 1
    source_access_width: int | None = None
    source_sign_extend: cython.bint = False
    dst_index_global_displacement: int | None = None
    dst_index_stack_offset: int | None = None
    dst_index_immediate: int | None = None
    dst_index_scale: cython.longlong = 1
    dst_index_byte_scale: cython.longlong = 1
    source_register_offset: int | None = None


@dataclasses.dataclass(frozen=True, )
class DirectStackWriteSite8616:
    """One explicit binary instruction write to a BP-relative stack range."""

    dst_offset: cython.longlong
    width: cython.longlong
    ins_addr: cython.longlong

    def overlaps(self, offset: cython.longlong, width: cython.longlong) -> cython.bint:
        """Return whether this write overlaps the requested BP-relative range."""
        return self.dst_offset < offset + width and offset < self.dst_offset + self.width


@dataclasses.dataclass(frozen=True, )
class DirectStackWriteInventory8616:
    """Typed Lowering inventory for exact binary BP-relative write provenance.

    The fields after ``failure_count`` describe the decoded run a consumer may
    reason over, and ``instruction_classes_complete`` states whether the decoded
    instructions exposed the metadata they were derived from: ``read_sites`` are
    the accesses proven to read, ``execution_barrier_addrs`` are instructions that
    transfer control or access memory without an explicit BP-relative operand,
    ``branch_target_addrs`` are the direct branch targets, and
    ``unresolved_branch_addrs`` are branches whose target the inventory cannot
    read. An older producer that omits them leaves all three empty.
    """

    decoded_instruction_addrs: object
    write_sites: object
    unknown_write_sites: object
    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    #: Whether every decoded instruction exposed the typed metadata the classes
    #: need; a consumer must refuse a proof over an inventory without it.
    instruction_classes_complete: cython.bint = False
    #: BP-relative accesses Capstone classified as reads; they stay listed in
    #: ``unknown_write_sites`` as well, whose accounting counts every non-write.
    read_sites: object = ()
    execution_barrier_addrs: frozenset[cython.longlong] = frozenset()
    branch_target_addrs: frozenset[cython.longlong] = frozenset()
    unresolved_branch_addrs: frozenset[cython.longlong] = frozenset()

    def classify(
        self,
        *,
        ins_addr: cython.longlong,
        dst_offset: cython.longlong,
        width: cython.longlong,
    ) -> DirectStackWriteClassification8616:
        """Classify one tagged assignment against exact decoded instructions."""
        if ins_addr not in self.decoded_instruction_addrs:
            return DirectStackWriteClassification8616.UNKNOWN
        if any(
            operator.eq(site.ins_addr, ins_addr) and site.overlaps(dst_offset, width)
            for site in iter(self.unknown_write_sites)
        ):
            return DirectStackWriteClassification8616.UNKNOWN
        if any(
            operator.eq(site.ins_addr, ins_addr) and site.overlaps(dst_offset, width)
            for site in iter(self.write_sites)
        ):
            return DirectStackWriteClassification8616.EXACT_WRITE
        return DirectStackWriteClassification8616.PROVEN_NOT_WRITE


@dataclasses.dataclass(frozen=True)
class DirectStackSlotCopy8616:
    """One materialized copy between BP-relative stack slots, ``[bp+dst] := [bp+src]``.

    ``width`` bytes were stored at ``ins_addr``. ``source_access_width`` and
    ``source_sign_extend`` carry the narrowed or sign-extended source Lowering
    proved; a plain same-width copy has ``None`` and ``False``.
    """

    dst_offset: cython.longlong
    width: cython.longlong
    source_offset: cython.longlong
    source_access_width: int | None
    source_sign_extend: cython.bint
    ins_addr: cython.longlong


@dataclasses.dataclass(frozen=True)
class DirectStackSlotCopyRead8616:
    """Closed read of the slot copies among the materialized direct stack moves.

    ``raw_record_count`` is every record offered; the materialized records split
    into ``copies`` (a stack slot copied from another stack slot) and
    ``other_source_kind_count`` (well-formed records of any other source kind);
    ``refused_record_count`` counts records whose values prove nothing and which
    are never repaired.
    """

    copies: tuple[DirectStackSlotCopy8616, ...]
    raw_record_count: cython.longlong
    other_source_kind_count: cython.longlong
    refused_record_count: cython.longlong


def read_direct_stack_slot_copies_8616(evidence: object) -> DirectStackSlotCopyRead8616:
    """Read the slot copies among the direct stack moves Lowering materialized.

    Dynamic codegen boundary: Lowering attaches the records of its materialized
    ``DirectStackMoveFact8616`` objects to the third-party angr codegen as a
    sequence of ``(key, value)`` sequences. Only a record whose typed values
    prove a copy from another BP-relative slot becomes a ``DirectStackSlotCopy8616``.
    """
    copies: list[DirectStackSlotCopy8616] = []
    raw_count = 0
    other_count = 0
    refused_count = 0
    for record in evidence if isinstance(evidence, (tuple, list)) else ():
        raw_count += 1
        values = _direct_stack_move_record_values_8616(record)
        kind = _direct_stack_move_record_kind_8616(values)
        if values is None or kind is None:
            refused_count += 1
            continue
        if kind is not DirectStackMoveSourceKind8616.STACK_SLOT:
            other_count += 1
            continue
        dst_offset = values.get("dst_offset")
        width = values.get("width")
        source_offset = values.get("source_offset")
        ins_addr = values.get("ins_addr")
        access_width = values.get("source_access_width")
        sign_extend = values.get("source_sign_extend", False)
        if not (
            isinstance(dst_offset, int)
            and isinstance(width, int)
            and isinstance(source_offset, int)
            and isinstance(ins_addr, int)
            and (access_width is None or isinstance(access_width, int))
            and isinstance(sign_extend, (bool, int))
        ):
            refused_count += 1
            continue
        copies.append(
            DirectStackSlotCopy8616(
                int(dst_offset),
                int(width),
                int(source_offset),
                access_width,
                bool(sign_extend),
                int(ins_addr),
            )
        )
    return DirectStackSlotCopyRead8616(
        tuple(dict.fromkeys(copies)),
        raw_count,
        other_count,
        refused_count,
    )


def _direct_stack_move_record_values_8616(record: object) -> dict[str, object] | None:
    """Return the typed values of one legacy pair-tuple record, or ``None`` when malformed."""
    if not isinstance(record, (tuple, list)):
        return None
    values: dict[str, object] = {}
    for item in record:
        if not isinstance(item, (tuple, list)) or len(item) != 2 or not isinstance(item[0], str):
            return None
        values[item[0]] = item[1]
    return values


def _direct_stack_move_record_kind_8616(values: object) -> DirectStackMoveSourceKind8616 | None:
    """Return the source kind a record proves: the enum, its name or its value; nothing else."""
    if not isinstance(values, dict):
        return None
    kind = values.get("source_kind")
    if isinstance(kind, DirectStackMoveSourceKind8616):
        return kind
    if not isinstance(kind, str):
        return None
    for member in DirectStackMoveSourceKind8616:
        if kind in (member.name, member.value):
            return member
    return None


@dataclasses.dataclass(frozen=True, )
class DirectStackMoveExtentEvidence8616:
    """Closed evidence loop for an inventory-proven function decode extension."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    function_addr: int | None
    original_end: int | None
    proven_end: int | None
    recovered_fact_count: cython.longlong


class _DirectStackMoveExtentEvidenceOwner8616(Protocol):
    """Typed owned evidence field carried by an angr codegen object."""

    _inertia_direct_stack_move_extent_evidence_8616: DirectStackMoveExtentEvidence8616


class _DirectStackWriteInventoryOwner8616(Protocol):
    """Typed stack-write inventory field carried by an angr codegen object."""

    _inertia_direct_stack_write_inventory_8616: DirectStackWriteInventory8616


@dataclasses.dataclass(frozen=True, )
class DirectStackFunctionTarget8616:
    """Resolved near-code pointer target for a function-pointer stack store."""

    name: object
    addr: cython.longlong
    evidence: DirectStackFunctionTargetEvidence8616


@dataclasses.dataclass(frozen=True, )
class DirectStackReloadFact8616:
    """Binary-proven register reload from a materialized BP-relative stack slot."""

    source_offset: cython.longlong
    width: cython.longlong
    dst_reg_id: cython.longlong
    dst_reg_name: object
    ins_addr: cython.longlong
    source_store_ins_addr: cython.longlong
    source_kind: DirectStackMoveSourceKind8616


class _DirectStackReloadPlacement8616(Enum):
    """Typed outcome of placing one proven register reload in structured C."""

    NO_MATCH = "no_match"
    ALREADY_PRESENT = "already_present"
    MATERIALIZED = "materialized"

    @property
    def present(self) -> cython.bint:
        """Return whether the reload semantics are present after the operation."""
        return self is not _DirectStackReloadPlacement8616.NO_MATCH

    @property
    def changed(self) -> cython.bint:
        """Return whether this operation changed the structured C AST."""
        return self is _DirectStackReloadPlacement8616.MATERIALIZED


def _materialized_store_fact_for_reload_8616(
    reload_fact: DirectStackReloadFact8616,
    materialized_facts: object,
) -> DirectStackMoveFact8616 | None:
    """Return the unique materialized store fact that owns one exact reload."""
    candidates = tuple(
        dict.fromkeys(
            fact
            for fact in iter(materialized_facts)
            if operator.eq(fact.ins_addr, reload_fact.source_store_ins_addr)
            and operator.eq(fact.dst_offset, reload_fact.source_offset)
            and operator.eq(fact.width, reload_fact.width)
            and fact.source_kind is reload_fact.source_kind
        )
    )
    return candidates[0] if len(candidates) == 1 else None


class StackCarrierDeltaSource8616(Enum):
    """Evidence source for a recovered virtual stack-pointer carrier delta."""

    SP_REGISTER_SEED = "sp_register_seed"
    STACK_REFERENCE_SEED = "stack_reference_seed"
    ALIAS_OBSERVATION = "alias_observation"


_STACK_CARRIER_DELTA_SOURCE_PRIORITY_8616 = {
    StackCarrierDeltaSource8616.SP_REGISTER_SEED: 1,
    StackCarrierDeltaSource8616.STACK_REFERENCE_SEED: 2,
    StackCarrierDeltaSource8616.ALIAS_OBSERVATION: 3,
}


_UNRESOLVED_STACK_OFFSET_8616 = object()


@cython.ccall
def _walk_dses_list_children_8616(
    value: object,
    node_stack: object,
    transform: Callable[[StructuredAstValue], StructuredAstValue],
) -> cython.bint:
    """Transform each element of a child list in place."""
    index: object
    item: object
    local_changed = False
    for index, item in enumerate(tuple(value)):
        if not type(item).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
            continue
        replacement = transform(item)
        if replacement is not item:
            value[index] = replacement
            local_changed = True
            continue
        candidate = value[index]
        if type(candidate).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
            node_stack.append(candidate)
    return local_changed


@cython.ccall
def _walk_dses_attr_children_8616(
    node: StructuredAstValue,
    node_stack: object,
    transform: Callable[[StructuredAstValue], StructuredAstValue],
) -> cython.bint:
    """Transform each child-bearing attribute of one node in place."""
    value: object
    attr: object
    local_changed = False
    for attr in (
        "statements",
        "lhs",
        "rhs",
        "operand",
        "expr",
        "init",
        "condition",
        "iteration",
        "body",
        "else_node",
    ):
        if not hasattr(node, attr):
            continue
        try:
            value = getattr(node, attr)
        except Exception:
            continue
        if isinstance(value, list):
            if _walk_dses_list_children_8616(value, node_stack, transform):
                local_changed = True
        elif value is not None:
            replacement = transform(value)
            if replacement is not value:
                setattr(node, attr, replacement)
                local_changed = True
                continue
            node_stack.append(value)
    return local_changed


@cython.ccall
def _walk_dses_pair_children_8616(
    node: StructuredAstValue,
    node_stack: object,
    transform: Callable[[StructuredAstValue], StructuredAstValue],
) -> cython.bint:
    """Transform condition/body pairs of one node in place."""
    condition_and_nodes: object
    body: object
    cond: object
    condition_and_nodes = getattr(node, "condition_and_nodes", None)
    if not condition_and_nodes:
        return False
    local_changed = False
    new_pairs = []
    for cond, body in condition_and_nodes:
        new_cond = (
            transform(cond)
            if type(cond).__module__.startswith("angr.analyses.decompiler.structured_codegen")
            else cond
        )
        if new_cond is not cond:
            local_changed = True
        new_body = (
            transform(body)
            if type(body).__module__.startswith("angr.analyses.decompiler.structured_codegen")
            else body
        )
        if new_body is not body:
            local_changed = True
        if new_cond is cond and type(new_cond).__module__.startswith(
            "angr.analyses.decompiler.structured_codegen"
        ):
            node_stack.append(new_cond)
        if new_body is body and type(new_body).__module__.startswith(
            "angr.analyses.decompiler.structured_codegen"
        ):
            node_stack.append(new_body)
        new_pairs.append((new_cond, new_body))
    if local_changed:
        node.condition_and_nodes = new_pairs
    return local_changed


@cython.ccall
def _replace_children_walk_8616(
    root_node: object,
    seen: object,
    transform: Callable[[StructuredAstValue], StructuredAstValue],
) -> cython.bint:
    """Walk a structured tree once, transforming children in place."""
    node: object
    if root_node is None:
        return False
    node_stack: list[StructuredAstValue] = [root_node]
    local_changed = False
    while node_stack:
        node = node_stack.pop()
        if node is None or not type(node).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
            continue
        node_id = id(node)
        if node_id in seen:
            continue
        seen.add(node_id)
        if _walk_dses_attr_children_8616(node, node_stack, transform):
            local_changed = True
        if _walk_dses_pair_children_8616(node, node_stack, transform):
            local_changed = True
    return local_changed


@cython.ccall
def _direct_global_update_name_8616(project: AngrProjectValue, func_addr: int | None, displacement: cython.longlong) -> object:
    label: object
    labels: object
    labels = getattr(getattr(project, "kb", None), "labels", None)
    if isinstance(labels, dict):
        label = labels.get(displacement & 0xFFFF)
        if isinstance(label, str) and label.strip():
            return label.lstrip("_")
    return f"g_{displacement & 0xFFFF:04X}"


def _linear_block_covered_8616(
    blocks: object,
    linear_addr: StructuredAstValue,
    linear_size: StructuredAstValue,
    linear_insns: StructuredAstValue,
) -> cython.bint:
    """Check whether an existing block already covers the linear block."""
    block_addr: object
    block_size: object
    block: object
    for block in blocks:
        block_addr = getattr(block, "addr", None)
        block_size = getattr(block, "size", None)
        block_insns = _boundary_tuple_8616(getattr(getattr(block, "capstone", None), "insns", ()) or ())
        if not all(isinstance(value, int) for value in iter((linear_addr, linear_size, block_addr, block_size))):
            continue
        if (
            operator.eq(block_addr, linear_addr)
            and block_size >= linear_size
            and block_insns
            and len(block_insns) >= len(linear_insns)
        ):
            return True
    return False
