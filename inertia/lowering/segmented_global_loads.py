# cython: language_level=3, infer_types=True
"""Materialize proven segmented global loads and stores in generated C.

Layer: Types/Lowering.
Responsibility: materialize proven segmented global loads and stores from alias, widening, and typed evidence.
Consumes alias, widening, and typed facts; helper-shaped C nodes are rewritten
only after recovered segmented-memory evidence identifies the storage.
Do not recover semantics from COD, source, assembly, or rendered C text.
Postprocess and CLI may consume materialized loads, but proof belongs here.
"""

from __future__ import annotations

import builtins
import contextlib
import dataclasses
import itertools
import logging
import operator
import os
import re
import typing
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import field, replace
from enum import Enum
from typing import Any, cast

import cython
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CConstant,
    CDirtyExpression,
    CExpression,
    CExpressionStatement,
    CFunctionCall,
    CIndexedVariable,
    CStatements,
    CStructField,
    CSwitchCase,
    CTypeCast,
    CUnaryOp,
    CVariable,
    CVariableField,
)
from angr.sim_type import SimStruct, SimType, SimTypeChar, SimTypeLong, SimTypePointer, SimTypeShort, TypeRef
from angr.sim_variable import (
    SimMemoryVariable,
    SimRegisterVariable,
    SimStackVariable,
    SimVariable,
)
from capstone import CS_AC_READ
from capstone.x86_const import (
    X86_INS_ADD,
    X86_INS_CALL,
    X86_INS_CMP,
    X86_INS_CWD,
    X86_INS_IDIV,
    X86_INS_INC,
    X86_INS_LCALL,
    X86_INS_MOV,
    X86_INS_PUSH,
    X86_INS_SAL,
    X86_INS_SHL,
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_AL,
    X86_REG_AX,
    X86_REG_DX,
    X86_REG_INVALID,
    X86_REG_SP,
)

from inertia.alias.domains import register_domain_for_name
from inertia.frontend.x86_16.capstone_memory_segment import effective_capstone_memory_segment_8616
from inertia.frontend.x86_16.cod_extract import CODProcMetadata
from inertia.ir.core import IRAddress, MemSpace
from inertia.ir.segment_contract import SegmentAccessKind
from inertia.lowering.c_ast_utils import (
    _iter_c_nodes_deep_8616,
    _iter_c_statement_nodes_8616,
    _replace_c_children_8616,
    _same_c_expression_8616,
)
from inertia.lowering.codegen_metadata import (
    GlobalDeclarationArrayExtent8616,
    GlobalDeclarationArrayLength8616,
)
from inertia.pipeline.errors import PipelineHardError
from inertia.pipeline.structured_ast_query_index import (
    StructuredAstQueryIndex8616,
    StructuredAstQuerySession8616,
)
from inertia.semantics.callsite_summary import (
    CallsiteSummary8616,
    build_callsite_summary_inventory_8616,
    callsite_summary_inventory_8616,
)
from inertia.semantics.direct_call_result_storage import recover_direct_call_result_storage_facts_8616
from inertia.semantics.function_evidence_inventory import (
    FunctionEvidenceKind8616,
    collect_function_binary_evidence_8616,
)
from inertia.structuring.simple_loop_recovery import InsnSummary8616, _function_instruction_summaries_8616
from inertia.widening.global_object_layout import GlobalObjectLayout8616, GlobalObjectLayoutEvidence8616
from inertia.widening.segmented_load_identity import (
    SegmentedLoadIdentity8616,
    segmented_load_tags_8616,
)

from .aggregate_byte_projection import project_proven_aggregate_byte_8616
from .annotated_global_refs import collect_annotated_direct_global_refs_8616
from .bounded_global_array_declarations import (
    materialize_project_bounded_global_arrays_8616,
)
from .callee_global_object_interface import (
    materialize_callee_global_object_interface_8616,
)
from .callee_global_object_sources import (
    collect_project_global_object_source_evidence_8616,
)
from .cod_global_identity import (
    CodGlobalStorageSurface8616,
    reconcile_recorded_cod_global_storage_identities_8616,
    record_cod_global_storage_identities_8616,
)
from .far_pointer_segmented_load_evidence import (
    FarPointerSegmentedLoadEvidence8616,
    recover_far_pointer_segmented_loads_8616,
)
from .far_pointer_segmented_load_materialization import (
    materialize_far_pointer_segmented_loads_8616,
)
from .global_declarations import (
    NamedAggregateDeclarationCType8616,
    ctype_for_global_width_8616,
    initialize_global_declaration_specs_8616,
    merge_global_array_extents_8616,
    reconcile_strong_global_declaration_specs_8616,
    record_global_declaration_spec_8616,
    replace_global_declaration_spec_from_stronger_typed_evidence_8616,
)
from .global_symbol_names import (
    DSGlobalSymbolNameFact8616,
    reconcile_ds_global_local_declarations_8616,
    synchronize_ds_global_symbol_names_8616,
)
from .indexed_global_evidence import (
    IndexedSegmentedGlobalEvidence8616,
    merge_global_object_source_evidence_8616,
)
from .indexed_load_subviews import project_indexed_load_subview_8616, project_word_load_index_8616
from .named_type_definitions import record_named_type_definitions_8616
from .near_pointer_argument import (
    collect_near_pointer_argument_facts_8616,
)
from .physical_registers import physical_register_name_8616
from .project_global_object_layout import (
    DirectGlobalStorageEvidenceBoundary8616,
    collect_project_direct_global_object_layout_evidence_8616,
    collect_project_global_object_layout_evidence_8616,
)
from .real_mode_linear import (
    _callee_name_for_direct_stack_move_8616,
    _capstone_insns_for_direct_global_update_8616,
    _direct_global_update_blocks_8616,
    _direct_global_update_ordered_insns_8616,
    _direct_stack_move_register_name_8616,
    _direct_stack_move_segment_name_8616,
    _direct_zero_arg_call_before_8616,
    _stack_mem_operand_offset_width_8616,
    match_stable_ds_es_linear_global_access_8616,
)
from .register_constant_segmented_store import (
    recover_register_constant_segmented_stores_8616,
    recover_segment_register_memory_sources_8616,
)
from .runtime_memory_helpers import MemoryPointerHelper8616, memory_pointer_helper_8616
from .runtime_segment_access import (
    RuntimeSegmentAccessContext8616,
    build_runtime_segment_access_context_8616,
    runtime_segment_access_offset_expr_8616,
)
from .segment_access_policy import (
    instruction_addrs_from_node_8616,
    may_lower_codegen_access_to_entry_ds_object_8616,
    may_lower_codegen_address_to_entry_ds_object_8616,
)
from .segment_register_state import runtime_segment_name_for_variable_8616
from .semantic_cast import CSemanticCast8616
from .stack_value_projection import project_pointer_storage_value_8616
from .stack_variable_coordinates import machine_bp_offset_for_stack_variable_8616
from .storage_identity_facts import (
    StorageIdentityEvidenceKind8616,
    global_storage_identity_facts_8616,
)
from .store_projection_width import has_exact_store_projection_width_8616
from .straight_line_placement import adjacent_straight_line_statements_8616
from .wide_call_output_assignment_ast import _call_target_matches_8616
from .wide_call_return_recombine import (
    DIRECT_CALL_RETURN_STORE_EVIDENCE_TAG_8616,
    fold_tagged_wide_call_return_stores_8616,
)

log: logging.Logger = logging.getLogger(__name__)

CopyKey8616 = typing.TypeAliasType("CopyKey8616", str | tuple[str, int | str])
CodegenBoundary8616 = typing.TypeAliasType("CodegenBoundary8616", Any)
ProjectBoundary8616 = typing.TypeAliasType("ProjectBoundary8616", Any)
SyntheticGlobalsBoundary8616 = typing.TypeAliasType("SyntheticGlobalsBoundary8616", object)
CodMetadataBoundary8616 = typing.TypeAliasType("CodMetadataBoundary8616", object | None)
DwordUpdateMatch8616 = typing.TypeAliasType("DwordUpdateMatch8616", tuple[CAssignment, int] | None)
DwordStorePairMatch8616 = typing.TypeAliasType("DwordStorePairMatch8616", tuple[CAssignment, bool] | None)
_ANONYMOUS_DIRECT_SCALAR_CLASSIFIED_TAG_8616 = "inertia_x86_16_anonymous_direct_scalar_classified"
_ANONYMOUS_DIRECT_SCALAR_MATERIALIZED_TAG_8616 = "inertia_x86_16_anonymous_direct_scalar_materialized"
_NAMED_DIRECT_SCALAR_MATERIALIZED_TAG_8616 = "inertia_x86_16_named_direct_scalar_materialized"
_DIRECT_CALL_RETURN_STORE_EVIDENCE_TAG_8616 = DIRECT_CALL_RETURN_STORE_EVIDENCE_TAG_8616


@dataclasses.dataclass(frozen=True, )
class CapstoneMemoryView8616:
    """Typed memory operand with its effective, rather than override-only, segment."""

    segment: int | None
    base: int | None
    index: int | None
    displacement: int | None


@dataclasses.dataclass(frozen=True, )
class CapstoneOperandView8616:
    """Typed snapshot of one dynamic Capstone x86 operand."""

    raw: object
    kind: int | None
    access: int | None
    register: int | None
    size: int | None
    immediate: int | None
    memory: CapstoneMemoryView8616 | None


@dataclasses.dataclass(frozen=True, )
class CapstoneInstructionView8616:
    """Typed snapshot of one dynamic angr/Capstone instruction wrapper."""

    raw: object
    instruction_id: int | None
    address: int | None
    operands: object


class _CapstoneMemoryBoundary8616(typing.Protocol):
    """Dynamic fields exposed by a third-party Capstone memory operand."""

    segment: object
    base: object
    index: object
    disp: object


class _CapstoneOperandBoundary8616(typing.Protocol):
    """Dynamic fields exposed by a third-party Capstone x86 operand."""

    type: object
    access: object
    reg: object
    size: object
    imm: object
    mem: _CapstoneMemoryBoundary8616


class _CapstoneInstructionBoundary8616(typing.Protocol):
    """Dynamic fields exposed by a third-party Capstone instruction."""

    id: object
    address: object
    operands: object


class _CapstoneWrapperBoundary8616(typing.Protocol):
    """Dynamic instruction field exposed by an angr Capstone wrapper."""

    insn: object


class _TaggedCNodeBoundary8616(typing.Protocol):
    """Dynamic tags field exposed by third-party angr C AST nodes."""

    tags: Mapping[str, object]


class _CAssignmentBoundary8616(typing.Protocol):
    """Typed fields consumed from an angr C assignment after shape validation."""

    lhs: object
    rhs: object
    tags: object


class _TypeStoreBoundary8616(typing.Protocol):
    """Type registration surface exposed by angr's per-function type store."""

    def __getitem__(self, name: object) -> SimType:
        """Return one registered named type."""
        ...

    def __setitem__(self, name: object, value: TypeRef) -> None:
        """Register one named type reference."""

    def iter_own(self) -> Iterable[SimType]:
        """Iterate types rendered by this function's own type store."""
        ...


class _VariableManagerTypeBoundary8616(typing.Protocol):
    """Type-store field exposed by an angr function variable manager."""

    types: _TypeStoreBoundary8616

    def set_variable_type(
        self,
        variable: SimVariable,
        type_: SimType,
        *,
        name: object = None,
        override_bot: cython.bint = True,
        all_unified: cython.bint = False,
    ) -> None:
        """Assign one recovered type to a variable storage identity."""
        _ = variable, type_, name, override_bot, all_unified
        raise NotImplementedError

    def get_variable_type(self, variable: SimVariable) -> SimType | None:
        """Return the current type for one variable storage identity."""

    def get_variables(self, sort: object = None, collapse_same_ident: cython.bint = False) -> Iterable[SimVariable]:
        """Return variables known to this function manager."""
        _ = sort, collapse_same_ident
        raise NotImplementedError


class _CFunctionTypeBoundary8616(typing.Protocol):
    """Variable-manager field exposed by an angr structured C function."""

    addr: cython.longlong
    variable_manager: _VariableManagerTypeBoundary8616
    variables_in_use: object
    unified_local_vars: object


class _CodegenTypeBoundary8616(typing.Protocol):
    """Fields needed to register and render a recovered local aggregate type."""

    cfunc: _CFunctionTypeBoundary8616 | None
    show_local_types: cython.bint


class _CodegenStackAggregateFactBoundary8616(typing.Protocol):
    """Owned Lowering metadata used to survive later CFunction rebuilds."""

    _inertia_consumed_direct_global_boolean_carrier_ins_addrs_8616: object
    _inertia_global_declaration_specs_8616: object
    _inertia_named_global_aggregate_declaration_reconcile_stats_8616: NamedGlobalAggregateTypeReplayStats8616
    _inertia_named_global_aggregate_expression_replay_stats_8616: NamedGlobalAggregateExpressionReplayStats8616
    _inertia_named_global_aggregate_type_facts_8616: object
    _inertia_named_global_aggregate_type_replay_stats_8616: NamedGlobalAggregateTypeReplayStats8616
    _inertia_stack_aggregate_type_facts_8616: object
    _inertia_stack_aggregate_type_replay_stats_8616: StackAggregateTypeReplayStats8616
    _inertia_stack_aggregate_field_projection_facts_8616: object
    _inertia_stack_aggregate_field_projection_replay_stats_8616: StackAggregateFieldProjectionReplayStats8616
    _inertia_indexed_global_stack_aggregate_copy_facts_8616: object


@cython.ccall
def _optional_int_boundary_8616(value: object) -> int | None:
    """Narrow one dynamic third-party scalar to an integer."""

    return value if isinstance(value, int) else None


@cython.ccall
def _capstone_memory_view_8616(memory_raw: object) -> CapstoneMemoryView8616:
    """Snapshot one dynamic third-party Capstone memory operand."""

    memory = typing.cast(_CapstoneMemoryBoundary8616, memory_raw)
    try:
        segment = memory.segment
    except AttributeError:
        segment = None
    try:
        base = memory.base
    except AttributeError:
        base = None
    try:
        index = memory.index
    except AttributeError:
        index = None
    try:
        displacement = memory.disp
    except AttributeError:
        displacement = None
    return CapstoneMemoryView8616(
        segment=effective_capstone_memory_segment_8616(
            _optional_int_boundary_8616(segment), _optional_int_boundary_8616(base),
        ),
        base=_optional_int_boundary_8616(base),
        index=_optional_int_boundary_8616(index),
        displacement=_optional_int_boundary_8616(displacement),
    )


@cython.ccall
def _capstone_operand_view_8616(operand: object) -> CapstoneOperandView8616:
    """Snapshot one dynamic Capstone operand into a typed local contract."""
    memory_raw: object
    operand_boundary = typing.cast(_CapstoneOperandBoundary8616, operand)
    try:
        memory_raw = operand_boundary.mem
    except AttributeError:
        memory_raw = None
    memory = _capstone_memory_view_8616(memory_raw) if memory_raw is not None else None
    try:
        operand_kind = operand_boundary.type
    except AttributeError:
        operand_kind = None
    try:
        operand_access = operand_boundary.access
    except AttributeError:
        operand_access = None
    try:
        operand_register = operand_boundary.reg
    except AttributeError:
        operand_register = None
    try:
        operand_size = operand_boundary.size
    except AttributeError:
        operand_size = None
    try:
        operand_immediate = operand_boundary.imm
    except AttributeError:
        operand_immediate = None
    return CapstoneOperandView8616(
        raw=operand,
        kind=_optional_int_boundary_8616(operand_kind),
        access=_optional_int_boundary_8616(operand_access),
        register=_optional_int_boundary_8616(operand_register),
        size=_optional_int_boundary_8616(operand_size),
        immediate=_optional_int_boundary_8616(operand_immediate),
        memory=memory,
    )


@cython.ccall
def _capstone_instruction_view_8616(wrapper: object) -> CapstoneInstructionView8616:
    """Snapshot one dynamic angr/Capstone wrapper into a typed local contract."""

    wrapper_boundary = typing.cast(_CapstoneWrapperBoundary8616, wrapper)
    try:
        raw = wrapper_boundary.insn
    except AttributeError:
        raw = wrapper
    instruction_boundary = typing.cast(_CapstoneInstructionBoundary8616, raw)
    try:
        raw_operands = instruction_boundary.operands
    except AttributeError:
        raw_operands = ()
    operands: list[CapstoneOperandView8616] = [
        _capstone_operand_view_8616(operand)
        for operand in iter(tuple(raw_operands) if isinstance(raw_operands, Iterable) else ())
    ]
    try:
        instruction_id = instruction_boundary.id
    except AttributeError:
        instruction_id = None
    try:
        instruction_address = instruction_boundary.address
    except AttributeError:
        instruction_address = None
    return CapstoneInstructionView8616(
        raw=raw,
        instruction_id=_optional_int_boundary_8616(instruction_id),
        address=_optional_int_boundary_8616(instruction_address),
        operands=tuple(operands),
    )


@cython.ccall
def _codegen_switch_case_bodies_8616(node: object) -> tuple[object, ...]:
    """Return child bodies from an angr codegen switch-case node.

    Dynamic boundary: angr codegen CSwitchCase nodes do not expose a stable typed
    public contract for their ``cases`` field.
    """
    cases: object
    item: object

    cases = getattr(node, "cases", ())
    if not isinstance(cases, Iterable):
        return ()
    bodies: list[object] = []
    for item in cases:
        if not isinstance(item, tuple) or len(item) != 2:
            continue
        _case_value, body = item
        bodies.append(body)
    return tuple(bodies)


@cython.ccall
def _capstone_operands_8616(insn: object) -> tuple[object, ...]:
    """Return operands from a capstone instruction object.

    Dynamic boundary: capstone instruction operands are third-party runtime
    attributes rather than owned Inertia contracts.
    """
    operands: object

    operands = getattr(insn, "operands", ())
    if not isinstance(operands, Iterable):
        return ()
    return tuple(operands)


@cython.ccall
def _signed_remainder_register_aliases_8616(register_name: object) -> frozenset[str]:
    """Return the DX-family names that can carry a signed remainder."""
    if register_name.lower() in {"dx", "dl", "dh"}:
        return frozenset({"dx", "dl", "dh"})
    return frozenset({register_name.lower()})


@cython.ccall
def _invalidate_register_storage_carriers_8616(carriers: object, register_name: object) -> None:
    """Drop all carrier views sharing the written register's storage identity."""
    storage_domain: object
    candidate_name: object

    storage_domain = register_domain_for_name(register_name)
    for candidate_name in tuple(carriers):
        if candidate_name == register_name or (
            storage_domain is not None
            and operator.eq(register_domain_for_name(candidate_name), storage_domain)
        ):
            carriers.pop(candidate_name, None)


@cython.ccall
def _unwrap_codegen_expr_8616(node: object) -> object:
    """Unwrap nested angr codegen expression wrappers.

    Dynamic boundary: angr codegen nodes may carry an ``expr`` wrapper field
    without a stable typed class shared by all wrapper variants.
    """
    wrapped: object

    current = node
    while True:
        wrapped = getattr(current, "expr", None)
        if wrapped is None:
            return current
        current = wrapped


@cython.ccall
def _codegen_project_optional_8616(codegen: CodegenBoundary8616) -> object | None:
    """Return optional project context from dynamic angr codegen metadata."""

    # Dynamic boundary: angr codegen attaches project context opportunistically.
    return getattr(codegen, "project", None)


@cython.ccall
def _codegen_cfunc_optional_8616(codegen: CodegenBoundary8616) -> object | None:
    """Return optional CFunction context from dynamic angr codegen metadata."""

    # Dynamic boundary: angr codegen cfunc is optional on compatibility/test surfaces.
    return getattr(codegen, "cfunc", None)


@cython.ccall
def _debug_segmented_global_materialized_8616(kind: object, original: object, replacement: object) -> None:
    if not os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"):
        return
    log.warning(
        "[seg-global-materialized] kind=%s original=%s replacement=%s",
        kind,
        _debug_c_repr_8616(original),
        _debug_c_repr_8616(replacement),
    )


class SegmentedGlobalLoadDecision8616(Enum):
    """Classification for named segmented-global load materialization."""

    MATERIALIZED = "materialized"
    REFUSED_NO_EVIDENCE = "refused_no_evidence"
    REFUSED_NO_CFUNC = "refused_no_cfunc"
    REFUSED_HELPER_MISMATCH = "refused_helper_mismatch"
    REFUSED_SEGMENT_MISMATCH = "refused_segment_mismatch"
    REFUSED_OFFSET_MISMATCH = "refused_offset_mismatch"


class CompareRegisterGlobalCarrierDecision8616(Enum):
    """Classification for compare-register carrier materialization."""

    MATERIALIZED = "materialized"
    REFUSED_NO_EVIDENCE = "refused_no_evidence"
    REFUSED_NO_CFUNC = "refused_no_cfunc"
    REFUSED_NO_MATCHING_GLOBAL = "refused_no_matching_global"


class IndexedSegmentedGlobalDecision8616(Enum):
    """Classification for indexed segmented-global materialization."""

    MATERIALIZED = "materialized"
    REFUSED_NO_EVIDENCE = "refused_no_evidence"
    REFUSED_NO_CFUNC = "refused_no_cfunc"
    REFUSED_SHAPE_MISMATCH = "refused_shape_mismatch"


class SegmentLoadHelper8616(Enum):
    """Segmented memory load helper names and their proven widths."""

    SEG_U8 = "SEG_U8"
    SEG_U16 = "SEG_U16"
    SEG_U32 = "SEG_U32"

    @property
    def helper_name(self) -> object:
        """Return the generated helper function name."""

        return self.value

    @property
    def width(self) -> cython.longlong:
        """Return the byte width loaded by the helper."""

        if self is SegmentLoadHelper8616.SEG_U8:
            return 1
        if self is SegmentLoadHelper8616.SEG_U32:
            return 4
        return 2


class SegmentPointerHelper8616(Enum):
    """Segment pointer helper names used by generated C expressions."""

    SEG_PTR = "SEG_PTR"
    MK_FP = "MK_FP"

    @property
    def helper_name(self) -> object:
        """Return the generated helper function name."""

        return self.value


@dataclasses.dataclass(frozen=True, )
class NamedGlobalEvidence8616:
    """Named direct global evidence keyed by DS offset."""

    offset: cython.longlong
    name: object
    width: cython.longlong


@dataclasses.dataclass(frozen=True, )
class CompareRegisterGlobalCarrierEvidence8616:
    """Register carrier evidence for compares against direct globals."""

    reg_name: object
    offset: cython.longlong
    width: cython.longlong


@dataclasses.dataclass(frozen=True, )
class DwordGlobalZeroTestEvidence8616:
    """Adjacent low/high word evidence for a scalar dword zero-test."""

    base_offset: cython.longlong
    low_offset: cython.longlong
    high_offset: cython.longlong
    reg_name: object
    low_instruction_addr: int | None = None
    high_instruction_addr: int | None = None


@dataclasses.dataclass(frozen=True, )
class DwordGlobalZeroTestMaterializationRecord8616:
    """Closed evidence loop for materialized scalar dword zero-tests."""

    evidence: object
    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong


@dataclasses.dataclass(frozen=True, )
class IndexedSegmentedGlobalMaterializationRecord8616:
    """Cumulative typed evidence consumed by indexed-global materialization."""

    evidence: object
    materialized_count: cython.longlong


@dataclasses.dataclass(frozen=True, )
class IndexedGlobalReadCarrierMaterializationRecord8616:
    """Closed evidence loop for indexed loads replacing register carriers."""

    evidence: object
    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong


class AggregateTypeIdentityStrength8616(Enum):
    """Evidence scope supporting one recovered aggregate type identity."""

    FUNCTION_LOCAL = "function-local"
    PROJECT_COPY_FAMILY = "project-copy-family"


@dataclasses.dataclass(frozen=True, )
class NamedGlobalAggregateTypeFact8616:
    """Proven named global aggregate that must survive codegen rebuilds."""

    global_name: object
    struct_type: SimStruct
    array_len: GlobalDeclarationArrayLength8616
    identity_strength: AggregateTypeIdentityStrength8616 = (
        AggregateTypeIdentityStrength8616.FUNCTION_LOCAL
    )


@dataclasses.dataclass(frozen=True, )
class NamedGlobalAggregateTypeReplayStats8616:
    """Closed evidence loop for replaying named global aggregate declarations."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong


@dataclasses.dataclass(frozen=True, )
class NamedGlobalAggregateExpressionReplayStats8616:
    """Closed evidence loop for restoring named aggregate expression types."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    field_projection_count: cython.longlong
    changed: cython.bint


@dataclasses.dataclass(frozen=True, )
class StackAggregateTypeFact8616:
    """Proven aggregate type for one exact BP-relative stack identity."""

    base: object
    offset: cython.longlong
    width: cython.longlong
    struct_type: SimStruct


@dataclasses.dataclass(frozen=True, )
class StackAggregateTypeReplayStats8616:
    """Closed evidence loop for replaying aggregate stack declaration types."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong


@dataclasses.dataclass(frozen=True, )
class StackAggregateFieldProjectionFact8616:
    """Proven field projection between exact machine-BP stack identities."""

    source_base: object
    source_offset: cython.longlong
    destination_base: object
    destination_offset: cython.longlong
    field_offset: cython.longlong
    struct_type: SimStruct
    cast_source_type: SimType | None
    cast_destination_type: SimTypeChar


@dataclasses.dataclass(frozen=True, )
class StackAggregateFieldProjectionReplayStats8616:
    """Closed evidence loop for replaying proven stack aggregate projections."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong


@dataclasses.dataclass(frozen=True, )
class IndexedGlobalStackAggregateCopyFact8616:
    """Proven whole-value copy into an exact machine-BP stack identity."""

    source_global_offset: cython.longlong
    source_index_base: object
    source_index_offset: cython.longlong
    source_index_adjustment: cython.longlong
    destination_base: object
    destination_offset: cython.longlong
    width: cython.longlong
    struct_type: SimStruct
    load_ins_addr: cython.longlong
    store_ins_addr: cython.longlong


@dataclasses.dataclass(frozen=True, )
class IndexedSegmentedGlobalStackStore8616:
    """Exact BP-relative store consuming one indexed segmented-global load."""

    stack_offset: cython.longlong
    width: cython.longlong
    ins_addr: cython.longlong


class IndexedSegmentedGlobalLoadConsumer8616(Enum):
    """Binary destination class for one indexed segmented-global load."""

    REGISTER = "register"
    DIRECT_STACK = "direct_stack"
    COMPARISON = "comparison"


@dataclasses.dataclass(frozen=True, )
class IndexedSegmentedGlobalLoadSiteEvidence8616:
    """Binary-proven indexed DS load site and its stack-index provenance."""

    base_offset: cython.longlong
    width: cython.longlong
    index_stack_offset: cython.longlong
    index_shift: cython.longlong
    ins_addr: cython.longlong
    stack_stores: tuple[IndexedSegmentedGlobalStackStore8616, ...] = ()
    destination_register: object = None
    index_stack_width: cython.longlong = 2
    consumer: IndexedSegmentedGlobalLoadConsumer8616 = IndexedSegmentedGlobalLoadConsumer8616.REGISTER


@dataclasses.dataclass(frozen=True, )
class SignedRemainderStackSource8616:
    """Binary-proven signed remainder source carried from DX/DL into a store."""

    dividend_stack_offset: cython.longlong
    divisor_stack_offset: cython.longlong
    width: cython.longlong
    post_adjust: cython.longlong = 0


@dataclasses.dataclass(frozen=True, )
class IndexedSegmentedGlobalStoreEvidence8616:
    """Indexed global store evidence recovered from binary instructions."""

    base_offset: cython.longlong
    width: cython.longlong
    index_stack_offset: cython.longlong
    index_shift: cython.longlong
    ins_addr: cython.longlong
    source_base_offset: int | None = None
    source_width: int | None = None
    source_index_stack_offset: int | None = None
    source_index_shift: int | None = None
    source_stack_offset: int | None = None
    source_stack_width: int | None = None
    source_signed_remainder: SignedRemainderStackSource8616 | None = None


@dataclasses.dataclass(frozen=True, )
class DirectGlobalSymbolRef8616:
    """Direct global symbol reference aligned with binary memory evidence."""

    offset: cython.longlong
    name: object
    relative_disp: cython.longlong
    width: cython.longlong
    max_relative_disp: cython.longlong


@dataclasses.dataclass(frozen=True, )
class DirectSegmentedGlobalLoadEvidence8616:
    """Binary-proven direct segmented-memory load without symbol evidence."""

    offset: cython.longlong
    width: cython.longlong
    space: MemSpace
    ins_addr: cython.longlong


@dataclasses.dataclass(frozen=True, )
class DirectSegmentedGlobalStoreEvidence8616:
    """Binary-proven direct segmented-memory store without symbol evidence."""

    offset: cython.longlong
    width: cython.longlong
    space: MemSpace
    ins_addr: cython.longlong
    immediate_value: int | None = None
    segment_value: int | None = None
    segment_source: IRAddress | None = None


@dataclasses.dataclass(frozen=True, )
class GlobalAddressLiteralEvidence8616:
    """Global address literal evidence for pointer materialization."""

    offset: cython.longlong
    value: object


@dataclasses.dataclass(frozen=True, )
class CodOffsetGlobalRef8616:
    """COD sidecar global-offset reference record."""

    ins_addr: cython.longlong
    name: object
    relative_disp: cython.longlong
    opcode: int | None = None
    literal: object = None


@dataclasses.dataclass(frozen=True, )
class DirectGlobalUpdateEvidence8616:
    """Direct global word update evidence with a signed delta."""

    offset: cython.longlong
    width: cython.longlong
    delta: cython.longlong


@dataclasses.dataclass(frozen=True, )
class DirectGlobalBooleanStoreEvidence8616:
    """Evidence for CMP/SBB/NEG materialized boolean stores to direct globals."""

    source_offset: cython.longlong
    source_width: cython.longlong
    compare_value: cython.longlong
    dest_offset: cython.longlong
    dest_width: cython.longlong
    store_ins_addr: int | None = None
    compare_ins_addr: int | None = None
    sbb_ins_addr: int | None = None
    neg_ins_addr: int | None = None

    @property
    def carrier_ins_addrs(self) -> tuple[cython.longlong, ...]:
        """Return exact non-store instructions consumed by boolean lowering."""
        return tuple(
            address
            for address in iter((
                self.compare_ins_addr,
                self.sbb_ins_addr,
                self.neg_ins_addr,
            ))
            if isinstance(address, int)
        )


@dataclasses.dataclass(frozen=True, )
class DirectGlobalCallReturnStoreEvidence8616:
    """Direct scalar or dword global store evidence sourced from a call return."""

    offset: cython.longlong
    width: cython.longlong
    source_call_name: object
    source_call_target: int | None
    source_call_ins_addr: cython.longlong
    low_store_ins_addr: cython.longlong
    high_store_ins_addr: int | None

    @property
    def store_ins_addrs(self) -> tuple[cython.longlong, ...]:
        """Return the complete ordered instruction identity of the proven store."""

        if self.high_store_ins_addr is None:
            return (self.low_store_ins_addr,)
        return (self.low_store_ins_addr, self.high_store_ins_addr)


@dataclasses.dataclass(frozen=True, )
class _StandaloneCallSite8616:
    """One exact standalone structured-C call matched to binary evidence."""

    statements: CStatements
    index: cython.longlong
    statement: object
    call: CFunctionCall


@dataclasses.dataclass(frozen=True, )
class _AnonymousDirectStoreMaterializationResult8616:
    """Closed result counters for anonymous direct segmented stores."""

    changed: cython.bint
    classified_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong


@cython.dataclasses.dataclass()
class SegmentedGlobalLoadStats8616:
    """Materialization counters for segmented global lowering evidence."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0
    refused_no_evidence: cython.longlong = 0
    refused_no_cfunc: cython.longlong = 0
    refused_helper_mismatch: cython.longlong = 0
    refused_segment_mismatch: cython.longlong = 0
    refused_offset_mismatch: cython.longlong = 0
    compare_register_raw_fact_count: cython.longlong = 0
    compare_register_classified_count: cython.longlong = 0
    compare_register_materialized_count: cython.longlong = 0
    compare_register_refused_no_evidence: cython.longlong = 0
    compare_register_refused_no_cfunc: cython.longlong = 0
    compare_register_refused_no_matching_global: cython.longlong = 0
    indexed_raw_fact_count: cython.longlong = 0
    indexed_classified_count: cython.longlong = 0
    indexed_materialized_count: cython.longlong = 0
    indexed_load_site_raw_fact_count: cython.longlong = 0
    indexed_load_site_materialized_count: cython.longlong = 0
    indexed_store_materialized_count: cython.longlong = 0
    indexed_store_lvalue_raw_fact_count: cython.longlong = 0
    indexed_store_lvalue_materialized_count: cython.longlong = 0
    indexed_store_instruction_classified_count: cython.longlong = 0
    indexed_store_instruction_materialized_count: cython.longlong = 0
    indexed_store_instruction_failure_count: cython.longlong = 0
    indexed_store_affine_source_raw_fact_count: cython.longlong = 0
    indexed_store_affine_source_classified_count: cython.longlong = 0
    indexed_store_affine_source_materialized_count: cython.longlong = 0
    indexed_store_affine_source_failure_count: cython.longlong = 0
    indexed_store_source_carrier_removed_count: cython.longlong = 0
    indexed_stack_aggregate_type_promoted_count: cython.longlong = 0
    indexed_stack_aggregate_byte_cast_projected_count: cython.longlong = 0
    indexed_byte_store_lvalue_materialized_count: cython.longlong = 0
    indexed_byte_store_source_materialized_count: cython.longlong = 0
    direct_symbol_store_materialized_count: cython.longlong = 0
    direct_symbol_update_raw_fact_count: cython.longlong = 0
    direct_symbol_update_materialized_count: cython.longlong = 0
    direct_symbol_boolean_store_raw_fact_count: cython.longlong = 0
    direct_symbol_boolean_store_materialized_count: cython.longlong = 0
    direct_symbol_boolean_duplicate_pruned_count: cython.longlong = 0
    direct_symbol_call_return_raw_fact_count: cython.longlong = 0
    direct_symbol_call_return_materialized_count: cython.longlong = 0
    direct_symbol_call_return_carrier_removed_count: cython.longlong = 0
    direct_symbol_segment_pointer_self_assignment_removed_count: cython.longlong = 0
    indexed_refused_no_evidence: cython.longlong = 0
    indexed_refused_no_cfunc: cython.longlong = 0
    indexed_refused_shape_mismatch: cython.longlong = 0
    direct_symbol_raw_fact_count: cython.longlong = 0
    direct_symbol_materialized_count: cython.longlong = 0
    anonymous_direct_raw_fact_count: cython.longlong = 0
    anonymous_direct_normalized_fact_count: cython.longlong = 0
    anonymous_direct_classified_fact_count: cython.longlong = 0
    anonymous_direct_materialized_count: cython.longlong = 0
    anonymous_direct_failure_count: cython.longlong = 0
    anonymous_direct_store_raw_fact_count: cython.longlong = 0
    anonymous_direct_store_normalized_fact_count: cython.longlong = 0
    anonymous_direct_store_classified_fact_count: cython.longlong = 0
    anonymous_direct_store_materialized_count: cython.longlong = 0
    anonymous_direct_store_failure_count: cython.longlong = 0

    @cython.ccall
    def record(self, decision: SegmentedGlobalLoadDecision8616) -> None:
        """Record a named/direct segmented-global materialization decision."""

        if decision is SegmentedGlobalLoadDecision8616.MATERIALIZED:
            self.materialized_count += 1
            return
        self.failure_count += 1
        if decision is SegmentedGlobalLoadDecision8616.REFUSED_NO_EVIDENCE:
            self.refused_no_evidence += 1
        elif decision is SegmentedGlobalLoadDecision8616.REFUSED_NO_CFUNC:
            self.refused_no_cfunc += 1
        elif decision is SegmentedGlobalLoadDecision8616.REFUSED_HELPER_MISMATCH:
            self.refused_helper_mismatch += 1
        elif decision is SegmentedGlobalLoadDecision8616.REFUSED_SEGMENT_MISMATCH:
            self.refused_segment_mismatch += 1
        elif decision is SegmentedGlobalLoadDecision8616.REFUSED_OFFSET_MISMATCH:
            self.refused_offset_mismatch += 1

    @cython.ccall
    def record_compare(self, decision: CompareRegisterGlobalCarrierDecision8616) -> None:
        """Record a compare-register carrier materialization decision."""

        if decision is CompareRegisterGlobalCarrierDecision8616.MATERIALIZED:
            self.compare_register_materialized_count += 1
            self.materialized_count += 1
            return
        self.failure_count += 1
        if decision is CompareRegisterGlobalCarrierDecision8616.REFUSED_NO_EVIDENCE:
            self.compare_register_refused_no_evidence += 1
        elif decision is CompareRegisterGlobalCarrierDecision8616.REFUSED_NO_CFUNC:
            self.compare_register_refused_no_cfunc += 1
        elif decision is CompareRegisterGlobalCarrierDecision8616.REFUSED_NO_MATCHING_GLOBAL:
            self.compare_register_refused_no_matching_global += 1

    @cython.ccall
    def record_indexed(self, decision: IndexedSegmentedGlobalDecision8616) -> None:
        """Record an indexed segmented-global materialization decision."""

        if decision is IndexedSegmentedGlobalDecision8616.MATERIALIZED:
            self.indexed_materialized_count += 1
            self.materialized_count += 1
            return
        self.failure_count += 1
        if decision is IndexedSegmentedGlobalDecision8616.REFUSED_NO_EVIDENCE:
            self.indexed_refused_no_evidence += 1
        elif decision is IndexedSegmentedGlobalDecision8616.REFUSED_NO_CFUNC:
            self.indexed_refused_no_cfunc += 1
        elif decision is IndexedSegmentedGlobalDecision8616.REFUSED_SHAPE_MISMATCH:
            self.indexed_refused_shape_mismatch += 1


@cython.dataclasses.dataclass
class _NamedSegGlobalLoadRun8616:
    """Run state for named segmented-global load materialization."""

    project: ProjectBoundary8616
    codegen: CodegenBoundary8616
    cfunc: _CFunctionTypeBoundary8616
    stats: SegmentedGlobalLoadStats8616
    evidence_by_offset: object
    direct_by_offset: object
    anonymous_by_offset: object
    zero_test_evidence: object
    dirty_assignments: object
    created: object = field(default_factory=dict)
    materialized_zero_test_evidence: object = field(default_factory=set)
    zero_test_materialized_count: cython.longlong = 0
    anonymous_classified_nodes: object = field(default_factory=set)
    anonymous_materialized_nodes: object = field(default_factory=set)

    @cython.ccall
    def should_process_child_8616(self, current: object, attr: object) -> cython.bint:
        """Skip assignment LHS roots and indexed-variable bases during rewriting."""
        if isinstance(current, CAssignment) and attr == "lhs":
            return False
        return not (isinstance(current, CIndexedVariable) and attr == "variable")

    @cython.ccall
    def transform_8616(self, node: object) -> object:
        """Rewrite one node when its global-load role is proven."""
        indexed_projection: object
        pair_expr: object
        replaced: object
        if isinstance(node, CVariable) and isinstance(
            node.tags.get(_NAMED_DIRECT_SCALAR_MATERIALIZED_TAG_8616),
            SegmentedLoadIdentity8616,
        ):
            return node
        replaced = self._transform_zero_test_8616(node)
        if replaced is not None:
            return replaced
        pair_expr = _materialize_direct_global_load_pair_expr_8616(
            self.codegen,
            node,
            self.evidence_by_offset,
            self.direct_by_offset,
            self.stats,
            dirty_assignments=self.dirty_assignments,
        )
        if pair_expr is not None:
            return _with_replacement_tags_8616(node, pair_expr)
        if isinstance(node, CVariable):
            return self._transform_cvar_8616(node)
        indexed_projection = _make_dword_scalar_indexed_subword_projection_expr_8616(
            self.codegen,
            node,
            self.direct_by_offset,
            self.zero_test_evidence,
        )
        if indexed_projection is not None:
            self.stats.direct_symbol_materialized_count += 1
            self.stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
            return _with_replacement_tags_8616(node, indexed_projection)
        if not isinstance(node, CFunctionCall):
            return node
        return self._transform_helper_call_8616(node)

    def _transform_zero_test_8616(self, node: object) -> object | None:
        """Materialize a proven dword zero-test expression node."""
        matched_evidence: object
        zero_test_expr: object
        zero_test_expr = _materialize_direct_global_zero_test_or_expr_8616(
            self.codegen,
            node,
            self.direct_by_offset,
            self.zero_test_evidence,
        )
        if zero_test_expr is None:
            return None
        variable = zero_test_expr.variable if isinstance(zero_test_expr, CVariable) else None
        scalar_addr = variable.addr if isinstance(variable, SimMemoryVariable) else None
        if isinstance(scalar_addr, int):
            matched_evidence = next(
                (
                    item
                    for item in iter(self.zero_test_evidence)
                    if operator.eq((item.base_offset & 0xFFFF), (scalar_addr & 0xFFFF))
                ),
                None,
            )
            if matched_evidence is not None:
                self.materialized_zero_test_evidence.add(matched_evidence)
                self.zero_test_materialized_count += 1
        self.stats.direct_symbol_materialized_count += 1
        self.stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
        return cast(object, _with_replacement_tags_8616(node, zero_test_expr))

    @cython.ccall
    def _transform_cvar_8616(self, node: CVariable) -> object:
        """Rewrite a CVariable node through direct-ref or anonymous-load evidence."""
        anonymous_evidence: object
        direct_load_evidence: object
        direct_ref: object
        expr: object
        identity: object
        if isinstance(
            node.tags.get(_ANONYMOUS_DIRECT_SCALAR_MATERIALIZED_TAG_8616),
            SegmentedLoadIdentity8616,
        ):
            return node
        identity = _direct_memory_cvar_identity_8616(node)
        anonymous_evidence = self.anonymous_by_offset.get(identity) if identity is not None else None
        direct_ref = _direct_ref_for_cvariable_8616(node, self.direct_by_offset)
        if direct_ref is not None:
            direct_load_evidence = self.anonymous_by_offset.get(
                (direct_ref.offset & 0xFFFF, direct_ref.width)
            )
            direct_instruction_addrs = (
                frozenset({direct_load_evidence.ins_addr})
                if direct_load_evidence is not None
                else frozenset()
            )
            if not may_lower_codegen_access_to_entry_ds_object_8616(
                self.codegen,
                node,
                instruction_addrs=direct_instruction_addrs,
                segment_register="ds",
                offset=direct_ref.offset,
                width=direct_ref.width, access_kind=SegmentAccessKind.READ,
            ):
                self.stats.record(SegmentedGlobalLoadDecision8616.REFUSED_SEGMENT_MISMATCH)
                return node
            expr = _make_direct_global_symbol_or_projection_expr_8616(
                self.codegen,
                direct_ref,
                direct_ref.width,
                self.direct_by_offset,
            )
            if expr is not None:
                self.stats.direct_symbol_materialized_count += 1
                self.stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
                return _with_replacement_tags_8616(node, expr)
        if anonymous_evidence is not None:
            node_id = id(node)
            if node_id not in self.anonymous_classified_nodes:
                self.anonymous_classified_nodes.add(node_id)
                self.stats.anonymous_direct_classified_fact_count += 1
                self.stats.classified_fact_count += 1
            expr = _make_direct_segmented_global_load_expr_8616(self.project, self.codegen, anonymous_evidence)
            if expr is not None:
                expr.tags[_ANONYMOUS_DIRECT_SCALAR_CLASSIFIED_TAG_8616] = SegmentedLoadIdentity8616(
                    space=anonymous_evidence.space,
                    offset=anonymous_evidence.offset & 0xFFFF,
                    width=anonymous_evidence.width,
                    region=self.cfunc.addr,
                )
                resolved_expr = self.transform_8616(expr)
                if resolved_expr is expr:
                    if node_id not in self.anonymous_materialized_nodes:
                        self.anonymous_materialized_nodes.add(node_id)
                        self.stats.anonymous_direct_materialized_count += 1
                    self.stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
                return resolved_expr
        return node

    @cython.ccall
    def _helper_direct_ref_expr_8616(
        self, node: object, direct_ref: DirectGlobalSymbolRef8616, offset: cython.longlong, width: cython.longlong
    ) -> tuple[object | None, cython.bint]:
        """Resolve a direct-ref helper load; returns (expr, refused_segment)."""
        expr: object
        if not may_lower_codegen_access_to_entry_ds_object_8616(
            self.codegen,
            node,
            segment_register="ds",
            offset=offset,
            width=width, access_kind=SegmentAccessKind.READ,
        ):
            self.stats.record(SegmentedGlobalLoadDecision8616.REFUSED_SEGMENT_MISMATCH)
            return None, True
        expr = _make_direct_global_symbol_or_projection_expr_8616(
            self.codegen,
            direct_ref,
            width,
            self.direct_by_offset,
        )
        if expr is not None:
            self.stats.direct_symbol_materialized_count += 1
            self.stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
            return _with_replacement_tags_8616(node, expr), False
        return None, False

    @cython.ccall
    def _transform_helper_call_8616(self, node: CFunctionCall) -> object:
        """Rewrite a segment-load helper call through proven global evidence."""
        byte_expr: object
        direct_expr: object
        direct_ref: object
        helper: object
        parsed: object
        helper = _segment_load_helper_8616(node)
        if helper is None:
            self.stats.record(SegmentedGlobalLoadDecision8616.REFUSED_HELPER_MISMATCH)
            return node
        parsed = self._helper_call_offset_8616(node)
        if parsed is None:
            return node
        args, offset = parsed
        direct_ref = self.direct_by_offset.get((offset & 0xFFFF, helper.width))
        if direct_ref is not None:
            direct_expr, direct_refused = self._helper_direct_ref_expr_8616(node, direct_ref, offset, helper.width)
            if direct_refused:
                return node
            if direct_expr is not None:
                return direct_expr
        if not self._helper_segment_allowed_8616(node, args[0], offset, helper.width):
            return node
        if helper.width == 1:
            byte_expr = self._helper_covering_byte_expr_8616(node, offset)
            if byte_expr is not None:
                return byte_expr
        return self._helper_evidence_expr_8616(node, offset, helper.width)

    @cython.ccall
    def _helper_call_offset_8616(self, node: CFunctionCall) -> object:
        """Parse the helper call offset, recording the refusal reason on failure."""
        offset: object
        args = tuple(node.args or ())
        if len(args) != 2:
            self.stats.record(SegmentedGlobalLoadDecision8616.REFUSED_SEGMENT_MISMATCH)
            return None
        offset = _constant_int_8616(args[1])
        if offset is None:
            self.stats.record(SegmentedGlobalLoadDecision8616.REFUSED_OFFSET_MISMATCH)
            return None
        return args, offset

    @cython.ccall
    def _helper_segment_allowed_8616(self, node: object, segment_expr: object, offset: cython.longlong, width: cython.longlong) -> cython.bint:
        """Gate helper lowering on DS segment evidence and access permission."""
        allowed = _is_ds_segment_expr_8616(self.project, segment_expr) and may_lower_codegen_access_to_entry_ds_object_8616(
            self.codegen,
            node,
            segment_register="ds",
            offset=offset,
            width=width, access_kind=SegmentAccessKind.READ,
        )
        if not allowed:
            self.stats.record(SegmentedGlobalLoadDecision8616.REFUSED_SEGMENT_MISMATCH)
        return allowed

    @cython.ccall
    def _helper_covering_byte_expr_8616(self, node: object, offset: cython.longlong) -> object | None:
        """Materialize a byte projection when a wider direct ref covers the offset."""
        covering_ref: object
        expr: object
        covering_ref = _direct_global_ref_covering_byte_8616(self.direct_by_offset, offset & 0xFFFF)
        if covering_ref is None:
            return None
        expr = _make_direct_global_byte_projection_expr_8616(
            self.codegen,
            covering_ref,
            offset & 0xFFFF,
            self.direct_by_offset,
        )
        if expr is None:
            return None
        self.stats.direct_symbol_materialized_count += 1
        self.stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
        return cast(object, _with_replacement_tags_8616(node, expr))

    @cython.ccall
    def _helper_evidence_expr_8616(self, node: object, offset: cython.longlong, width: cython.longlong) -> object:
        """Resolve the helper call through anonymous or named global evidence."""
        anonymous_evidence: object
        item: object
        anonymous_evidence = _unambiguous_anonymous_direct_scalar_evidence_8616(
            self.anonymous_by_offset,
            offset,
            width,
        )
        if anonymous_evidence is not None:
            return self._materialize_anonymous_cvar_8616(node, anonymous_evidence, offset, width)
        item = self.evidence_by_offset.get(offset & 0xFFFF)
        if item is None or item.width < width:
            self.stats.record(SegmentedGlobalLoadDecision8616.REFUSED_OFFSET_MISMATCH)
            return node
        return self._materialize_named_cvar_8616(node, item, width)

    @cython.ccall
    def _materialize_anonymous_cvar_8616(
        self, node: CFunctionCall, anonymous_evidence: DirectSegmentedGlobalLoadEvidence8616, offset: cython.longlong, width: cython.longlong
    ) -> object:
        """Materialize a synthetic anonymous scalar global CVariable."""
        node_id = id(node)
        already_classified = isinstance(
            node.tags.get(_ANONYMOUS_DIRECT_SCALAR_CLASSIFIED_TAG_8616),
            SegmentedLoadIdentity8616,
        )
        if not already_classified and node_id not in self.anonymous_classified_nodes:
            self.anonymous_classified_nodes.add(node_id)
            self.stats.anonymous_direct_classified_fact_count += 1
            self.stats.classified_fact_count += 1
        name = f"g_{offset & 0xFFFF:04X}"
        _record_global_declaration_8616(self.codegen, width, name)
        if node_id not in self.anonymous_materialized_nodes:
            self.anonymous_materialized_nodes.add(node_id)
            self.stats.anonymous_direct_materialized_count += 1
        self.stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
        tags = dict(node.tags)
        tags[_ANONYMOUS_DIRECT_SCALAR_MATERIALIZED_TAG_8616] = SegmentedLoadIdentity8616(
            space=anonymous_evidence.space,
            offset=offset & 0xFFFF,
            width=width,
            region=self.cfunc.addr,
        )
        return CVariable(
            SimMemoryVariable(offset & 0xFFFF, width, name=name, region=self.cfunc.addr),
            variable_type=_type_for_width_8616(self.codegen, width),
            codegen=self.codegen,
            tags=tags,
        )

    @cython.ccall
    def _materialize_named_cvar_8616(self, node: CFunctionCall, item: NamedGlobalEvidence8616, width: cython.longlong) -> object:
        """Materialize or reuse a named scalar global CVariable."""
        cvar: object
        key = (item.offset & 0xFFFF, width)
        cvar = self.created.get(key)
        if cvar is None:
            cvar = CVariable(
                SimMemoryVariable(
                    item.offset & 0xFFFF, width, name=_sanitize_identifier_8616(item.name), region=self.cfunc.addr
                ),
                variable_type=_type_for_width_8616(self.codegen, width),
                codegen=self.codegen,
                tags={
                    _NAMED_DIRECT_SCALAR_MATERIALIZED_TAG_8616: SegmentedLoadIdentity8616(
                        space=MemSpace.DS,
                        offset=item.offset & 0xFFFF,
                        width=width,
                        region=self.cfunc.addr,
                    )
                },
            )
            self.created[key] = cvar
            _record_global_declaration_8616(self.codegen, width, _sanitize_identifier_8616(item.name))
        self.stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
        return _with_replacement_tags_8616(node, cvar)

    def transform_assignment_lvalue_reads_8616(self, root: object) -> cython.bint:
        """Materialize reads used to compute assignment destinations."""
        assignment: object
        lvalues_changed = False
        for assignment in (
            node
            for node in builtins.iter(_iter_c_nodes_deep_8616(root))
            if isinstance(node, CAssignment)
        ):
            if _replace_c_children_8616(
                assignment.lhs,
                self.transform_8616,
                should_process_child=self.should_process_child_8616,
            ):
                lvalues_changed = True
        return lvalues_changed


def _record_dword_zero_test_materialization_8616(
    codegen: CodegenBoundary8616,
    zero_test_evidence: object,
    materialized_zero_test_evidence: object,
    zero_test_materialized_count: cython.longlong,
) -> None:
    """Merge this run's zero-test materializations into the codegen record."""
    try:
        previous_record = codegen._inertia_dword_global_zero_test_materialization_record_8616
    except AttributeError:
        previous_record = None
    previous_evidence = (
        previous_record.evidence
        if isinstance(previous_record, DwordGlobalZeroTestMaterializationRecord8616)
        else ()
    )
    previous_materialized_count = (
        previous_record.materialized_count
        if isinstance(previous_record, DwordGlobalZeroTestMaterializationRecord8616)
        else 0
    )
    combined_evidence = tuple(
        dict.fromkeys(tuple(previous_evidence) + tuple(sorted(materialized_zero_test_evidence, key=lambda item: item.base_offset)))
    )
    raw_fact_count = max(
        len(zero_test_evidence),
        previous_record.raw_fact_count
        if isinstance(previous_record, DwordGlobalZeroTestMaterializationRecord8616)
        else 0,
    )
    codegen._inertia_dword_global_zero_test_materialization_record_8616 = (
        DwordGlobalZeroTestMaterializationRecord8616(
            evidence=combined_evidence,
            raw_fact_count=raw_fact_count,
            normalized_fact_count=raw_fact_count,
            classified_fact_count=len(combined_evidence),
            materialized_count=previous_materialized_count + zero_test_materialized_count,
            failure_count=max(raw_fact_count - len(combined_evidence), 0),
        )
    )


def materialize_named_segmented_global_loads_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    synthetic_globals: SyntheticGlobalsBoundary8616,
    cod_metadata: CodMetadataBoundary8616 = None,
) -> cython.bint:
    """Materialize named DS global loads from proven lowering evidence."""
    cfunc: object
    function: object
    root: object

    stats = SegmentedGlobalLoadStats8616()
    evidence = _collect_named_global_evidence_8616(project, codegen, synthetic_globals, cod_metadata=cod_metadata)
    function = _active_function_8616(project, codegen)
    summaries = _function_instruction_summaries_8616(project, function) if function is not None else []
    direct_boolean_stores = _collect_direct_global_boolean_store_evidence_8616(
        summaries
    )
    direct_refs = _merge_direct_global_symbol_refs_8616(
        _sidecar_free_project_direct_global_scalar_refs_8616(project, cod_metadata),
        _collect_direct_global_symbol_refs_8616(cod_metadata, summaries),
        _collect_synthetic_direct_global_symbol_refs_8616(synthetic_globals, summaries),
        tuple(
            DirectGlobalSymbolRef8616(ref.offset, ref.name, 0, ref.width, 0)
            for ref in builtins.iter(collect_annotated_direct_global_refs_8616(function, summaries))
        ),
        _materialized_sidecar_free_dword_update_refs_8616(codegen, summaries),
        _sidecar_free_boolean_store_refs_8616(direct_boolean_stores),
    )
    anonymous_direct_loads = recover_direct_segmented_global_load_evidence_8616(project, function)
    zero_test_evidence = recover_dword_global_zero_test_evidence_8616(summaries)
    stats.raw_fact_count = len(evidence) + len(anonymous_direct_loads)
    stats.normalized_fact_count = len(evidence)
    stats.classified_fact_count = len(evidence)
    stats.direct_symbol_raw_fact_count = len(direct_refs)
    stats.anonymous_direct_raw_fact_count = len(anonymous_direct_loads)
    anonymous_by_offset = _normalize_direct_segmented_global_load_evidence_8616(anonymous_direct_loads)
    stats.anonymous_direct_normalized_fact_count = len(anonymous_by_offset)
    stats.normalized_fact_count += len(anonymous_by_offset)
    _seg_global_debug_log_8616(
        "[seg-global-loads] evidence=%s direct_refs=%s",
        tuple((item.offset & 0xFFFF, item.name, item.width) for item in iter(evidence)),
        tuple((item.offset & 0xFFFF, item.name, item.relative_disp, item.width) for item in iter(direct_refs)),
    )
    if not evidence and not direct_refs and not anonymous_by_offset:
        stats.record(SegmentedGlobalLoadDecision8616.REFUSED_NO_EVIDENCE)
        _store_stats_8616(codegen, stats)
        return False
    cfunc = codegen.cfunc
    if cfunc is None:
        stats.record(SegmentedGlobalLoadDecision8616.REFUSED_NO_CFUNC)
        _store_stats_8616(codegen, stats)
        return False

    run = _NamedSegGlobalLoadRun8616(
        project=project,
        codegen=codegen,
        cfunc=cfunc,
        stats=stats,
        evidence_by_offset={item.offset & 0xFFFF: item for item in iter(evidence)},
        direct_by_offset={(item.offset & 0xFFFF, item.width): item for item in iter(direct_refs)},
        anonymous_by_offset=anonymous_by_offset,
        zero_test_evidence=zero_test_evidence,
        dirty_assignments=_collect_unique_dirty_assignment_rhs_8616(cfunc),
    )

    changed = False
    for root in _cfunc_roots_8616(cfunc):
        new_root = run.transform_8616(root)
        if new_root is not root:
            changed = True
        if run.transform_assignment_lvalue_reads_8616(root):
            changed = True
        if _replace_c_children_8616(root, run.transform_8616, should_process_child=run.should_process_child_8616):
            changed = True
    if run.zero_test_materialized_count > 0:
        _record_dword_zero_test_materialization_8616(
            codegen,
            zero_test_evidence,
            run.materialized_zero_test_evidence,
            run.zero_test_materialized_count,
        )
    stats.anonymous_direct_failure_count = max(
        stats.anonymous_direct_classified_fact_count - stats.anonymous_direct_materialized_count,
        0,
    )
    stats.failure_count += stats.anonymous_direct_failure_count
    if stats.anonymous_direct_classified_fact_count > 0 and stats.anonymous_direct_materialized_count == 0:
        raise PipelineHardError(
            "classified anonymous direct segmented-global loads were not materialized"
        )
    _debug_remaining_segmented_global_load_nodes_8616(cfunc)
    _store_stats_8616(codegen, stats)
    return changed



def materialize_direct_global_symbol_stores_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    synthetic_globals: SyntheticGlobalsBoundary8616 | None = None,
    cod_metadata: CodMetadataBoundary8616 = None,
) -> cython.bint:
    """Materialize direct global stores after symbol evidence is proven."""
    function: object

    stats = SegmentedGlobalLoadStats8616()
    function = _active_function_8616(project, codegen)
    summaries = _function_instruction_summaries_8616(project, function) if function is not None else []
    direct_boolean_stores = _collect_direct_global_boolean_store_evidence_8616(
        summaries
    )
    direct_refs = _merge_direct_global_symbol_refs_8616(
        _sidecar_free_project_direct_global_scalar_refs_8616(project, cod_metadata),
        _collect_direct_global_symbol_refs_8616(cod_metadata, summaries),
        _collect_synthetic_direct_global_symbol_refs_8616(synthetic_globals, summaries),
        tuple(
            DirectGlobalSymbolRef8616(ref.offset, ref.name, 0, ref.width, 0)
            for ref in builtins.iter(collect_annotated_direct_global_refs_8616(function, summaries))
        ),
        _materialized_sidecar_free_dword_update_refs_8616(codegen, summaries),
        _sidecar_free_boolean_store_refs_8616(direct_boolean_stores),
    )
    record_cod_global_storage_identities_8616(
        codegen,
        cod_metadata if isinstance(cod_metadata, CODProcMetadata) else None,
        tuple(
            CodGlobalStorageSurface8616(
                offset=(ref.offset - ref.relative_disp) & 0xFFFF,
                width=ref.width,
                canonical_name=_sanitize_identifier_8616(ref.name),
            )
            for ref in iter(direct_refs)
        ),
    )
    codegen._inertia_direct_global_symbol_store_spans_8616 = tuple(
        (item.offset & 0xFFFF, max(1, int(item.width))) for item in iter(direct_refs)
    )
    direct_updates = _collect_direct_global_update_evidence_8616(summaries)
    direct_call_return_stores = _collect_direct_global_call_return_store_evidence_8616(
        project,
        function,
        callsite_summary_inventory_8616(codegen),
    )
    anonymous_direct_stores = recover_direct_segmented_global_store_evidence_8616(project, function)
    _seg_global_debug_log_8616(
        "[seg-global-stores] refs=%s updates=%s anonymous=%s",
        tuple((item.offset & 0xFFFF, item.name, item.relative_disp, item.width) for item in iter(direct_refs)),
        tuple((item.offset & 0xFFFF, item.width, item.delta) for item in iter(direct_updates)),
        tuple(
            (item.offset & 0xFFFF, item.width, item.space.value, item.ins_addr)
            for item in iter(anonymous_direct_stores)
        ),
    )
    stats.raw_fact_count = len(summaries)
    stats.direct_symbol_raw_fact_count = len(direct_refs)
    stats.direct_symbol_update_raw_fact_count = len(direct_updates)
    stats.direct_symbol_boolean_store_raw_fact_count = len(direct_boolean_stores)
    stats.direct_symbol_call_return_raw_fact_count = len(direct_call_return_stores)
    changed = materialize_direct_global_symbol_stores_from_evidence_8616(
        codegen,
        direct_refs,
        direct_updates=direct_updates,
        direct_boolean_stores=direct_boolean_stores,
        direct_call_return_stores=direct_call_return_stores,
        anonymous_direct_stores=anonymous_direct_stores,
        project=project,
        stats=stats,
    )
    name_facts = _direct_global_symbol_name_facts_8616(direct_refs, direct_updates)
    if synchronize_ds_global_symbol_names_8616(codegen, name_facts):
        changed = True
    if reconcile_ds_global_local_declarations_8616(codegen, name_facts):
        changed = True
    if reconcile_recorded_cod_global_storage_identities_8616(codegen):
        changed = True
    _store_stats_8616(codegen, stats)
    return changed


def _direct_global_symbol_name_facts_8616(
    direct_refs: object,
    direct_updates: object,
) -> tuple[DSGlobalSymbolNameFact8616, ...]:
    """Join named references and update-only facts into exact DS identities."""
    update: object
    name_facts_by_storage = {
        (fact.offset, fact.width): fact
        for fact in iter(
            DSGlobalSymbolNameFact8616(
                offset=(
                    (ref.offset - ref.relative_disp) & 0xFFFF
                    if ref.max_relative_disp > 0
                    and ref.relative_disp % ref.width == 0
                    else ref.offset & 0xFFFF
                ),
                width=ref.width,
                name=_sanitize_identifier_8616(ref.name),
            )
            for ref in iter(direct_refs)
        )
    }
    for update in direct_updates:
        key = (update.offset & 0xFFFF, update.width)
        name_facts_by_storage.setdefault(
            key,
            DSGlobalSymbolNameFact8616(
                offset=key[0],
                width=key[1],
                name=f"g_{key[0]:04X}",
            ),
        )
    return tuple(
        name_facts_by_storage[key] for key in builtins.iter(sorted(name_facts_by_storage))
    )


@cython.ccall
def _direct_store_evidence_maps_8616(
    direct_updates: object,
    direct_boolean_stores: object,
    direct_call_return_stores: object,
) -> tuple[
        dict[tuple[cython.longlong, cython.longlong], list[DirectGlobalUpdateEvidence8616]],
        dict[tuple[cython.longlong, cython.longlong], list[DirectGlobalBooleanStoreEvidence8616]],
        dict[tuple[cython.longlong, cython.longlong], list[DirectGlobalCallReturnStoreEvidence8616]],
    ]:
    """Index update/boolean/call-return store evidence by (offset, width)."""
    boolean_evidence: object
    call_return_evidence: object
    update_evidence: object
    direct_update_by_offset: dict[tuple[cython.longlong, cython.longlong], list[DirectGlobalUpdateEvidence8616]] = {}
    for update_evidence in direct_updates:
        direct_update_by_offset.setdefault(
            (update_evidence.offset & 0xFFFF, update_evidence.width), []
        ).append(update_evidence)
    direct_boolean_by_offset: dict[tuple[cython.longlong, cython.longlong], list[DirectGlobalBooleanStoreEvidence8616]] = {}
    for boolean_evidence in direct_boolean_stores:
        direct_boolean_by_offset.setdefault(
            (boolean_evidence.dest_offset & 0xFFFF, boolean_evidence.dest_width),
            [],
        ).append(boolean_evidence)
    direct_call_return_by_offset: dict[tuple[cython.longlong, cython.longlong], list[DirectGlobalCallReturnStoreEvidence8616]] = {}
    for call_return_evidence in direct_call_return_stores:
        direct_call_return_by_offset.setdefault(
            (call_return_evidence.offset & 0xFFFF, call_return_evidence.width),
            [],
        ).append(call_return_evidence)
    return direct_update_by_offset, direct_boolean_by_offset, direct_call_return_by_offset


@cython.ccall
def _rewrite_direct_global_assignment_lhs_8616(
    nodes: Iterable[object],
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Rewrite assignment destinations that match proven direct-store refs."""
    assignment: object
    identity: object
    ref: object
    replacement: object
    replacement_rhs: object
    stmt: object
    changed = False
    for stmt in nodes:
        assignment = _assignment_statement_8616(stmt)
        if assignment is None:
            continue
        lhs = assignment.lhs
        identity = _direct_global_lvalue_identity_8616(lhs)
        if identity is None:
            continue
        addr, width = identity
        ref = _direct_global_store_lvalue_ref_8616(direct_by_offset, addr, width)
        if ref is None:
            continue
        replacement, replacement_rhs = _make_direct_global_store_assignment_exprs_8616(
            codegen,
            ref,
            int(ref.width or width),
            assignment.rhs,
            direct_by_offset,
        )
        if replacement is None or _same_c_expression_8616(lhs, replacement):
            continue
        assignment.lhs = replacement
        if replacement_rhs is not None:
            assignment.rhs = replacement_rhs
        stats.direct_symbol_materialized_count += 1
        stats.direct_symbol_store_materialized_count += 1
        stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
        changed = True
    return changed


def _materialize_direct_global_stores_in_root_8616(
    root: object,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    direct_boolean_by_offset: object,
    direct_call_return_by_offset: object,
    direct_call_return_stores: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Run the ordered direct-store materialization passes over one cfunc root."""
    mutate: object
    root_changed = False
    passes: tuple[Callable[[], cython.bint], ...] = (
        lambda: _materialize_direct_global_dword_update_from_low_word_high_bytes_8616(
            root, codegen, direct_by_offset, direct_update_by_offset, stats
        ),
        lambda: _materialize_direct_global_word_store_pairs_8616(
            root, codegen, direct_by_offset, direct_update_by_offset, stats
        ),
        lambda: _materialize_direct_global_dword_update_from_low_word_high_bytes_8616(
            root, codegen, direct_by_offset, direct_update_by_offset, stats
        ),
        lambda: _materialize_direct_global_dword_update_preserving_carriers_8616(
            root, codegen, direct_by_offset, direct_update_by_offset, stats
        ),
        lambda: _materialize_direct_global_dword_update_from_scalar_preserve_8616(
            root, codegen, direct_by_offset, direct_update_by_offset, stats
        ),
        lambda: _materialize_direct_global_dword_update_from_low_word_scalar_preserve_8616(
            root, codegen, direct_by_offset, direct_update_by_offset, stats
        ),
        lambda: _materialize_nested_direct_global_call_return_store_8616(
            root, codegen, direct_by_offset, direct_call_return_stores, stats
        ),
        lambda: _materialize_direct_global_dword_store_pairs_8616(
            root, codegen, direct_by_offset, direct_call_return_by_offset, stats
        ),
    )
    if isinstance(root, CStatements):
        for mutate in passes:
            if mutate():
                root_changed = True
    if isinstance(root, CStatements):
        wide_return_report = fold_tagged_wide_call_return_stores_8616(
            root,
            direct_call_return_stores,
        )
        if wide_return_report.changed:
            stats.direct_symbol_call_return_materialized_count += wide_return_report.materialized_count
            stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
            root_changed = True
    if _materialize_direct_global_stores_in_root_session_8616(
        root,
        codegen,
        direct_by_offset,
        direct_update_by_offset,
        direct_boolean_by_offset,
        direct_call_return_stores,
        stats,
    ):
        root_changed = True
    return root_changed


def _materialize_direct_global_stores_in_root_session_8616(
    root: object,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    direct_boolean_by_offset: object,
    direct_call_return_stores: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Run the query-session-tracked direct-store passes over one root."""
    query_session: object
    mutate: object
    root_changed = False
    query_session = (
        StructuredAstQuerySession8616(root) if isinstance(root, CStatements) else None
    )
    if isinstance(root, CStatements) and query_session is not None:
        session_passes: tuple[Callable[[], cython.bint], ...] = (
            lambda: _materialize_direct_global_boolean_stores_8616(
                root,
                codegen,
                direct_by_offset,
                direct_boolean_by_offset,
                stats,
                query_index=query_session.current(),
            ),
            lambda: _remove_duplicate_direct_global_boolean_store_artifacts_8616(
                root,
                direct_boolean_by_offset,
                stats,
            ),
            lambda: _remove_direct_global_boolean_store_high_byte_merges_8616(
                root,
                direct_boolean_by_offset,
                stats,
            ),
        )
        for mutate in session_passes:
            if query_session.record_mutation(mutate()):
                root_changed = True
    nodes = (
        query_session.current().nodes
        if query_session is not None
        else _iter_c_nodes_deep_8616(root)
    )
    direct_assignment_changed = _rewrite_direct_global_assignment_lhs_8616(
        nodes,
        codegen,
        direct_by_offset,
        stats,
    )
    if query_session is not None:
        query_session.record_mutation(direct_assignment_changed)
    if direct_assignment_changed:
        root_changed = True
    if isinstance(root, CStatements) and query_session is not None:
        for mutate in (
            lambda: _remove_materialized_direct_global_call_return_carriers_8616(
                root,
                codegen,
                direct_call_return_stores,
                stats,
            ),
            lambda: _materialize_direct_global_dword_update_from_scalar_preserve_8616(
                root,
                codegen,
                direct_by_offset,
                direct_update_by_offset,
                stats,
            ),
            lambda: _remove_direct_global_redundant_high_byte_stores_8616(
                root,
                codegen,
                direct_by_offset,
                stats,
            ),
            lambda: _remove_segment_pointer_helper_self_assignments_8616(root, stats),
            lambda: _materialize_direct_global_single_byte_stores_8616(
                root,
                codegen,
                direct_by_offset,
                stats,
                query_index=query_session.current(),
            ),
        ):
            if query_session.record_mutation(mutate()):
                root_changed = True
    return root_changed



def _normalized_anonymous_direct_stores_8616(
    anonymous_direct_stores: object,
) -> tuple[DirectSegmentedGlobalStoreEvidence8616, ...]:
    """Deduplicate anonymous store evidence to supported widths and DS/ES spaces."""
    return tuple(
        dict.fromkeys(
            item
            for item in iter(anonymous_direct_stores)
            if item.width in {1, 2, 4}
            and item.space in {MemSpace.DS, MemSpace.ES}
        )
    )


@cython.ccall
def _run_anonymous_direct_store_phase_8616(
    project: ProjectBoundary8616 | None,
    codegen: CodegenBoundary8616,
    cfunc: object,
    anonymous_direct_stores: object,
    stats: SegmentedGlobalLoadStats8616,
) -> tuple[tuple[DirectSegmentedGlobalStoreEvidence8616, ...], _AnonymousDirectStoreMaterializationResult8616]:
    """Normalize and materialize anonymous stores, folding counts into stats."""
    normalized_anonymous_stores = _normalized_anonymous_direct_stores_8616(anonymous_direct_stores)
    stats.anonymous_direct_store_raw_fact_count = len(anonymous_direct_stores)
    stats.anonymous_direct_store_normalized_fact_count = len(normalized_anonymous_stores)
    codegen._inertia_required_direct_segmented_global_stores_8616 = normalized_anonymous_stores
    anonymous_result = _materialize_anonymous_direct_segmented_global_stores_8616(
        tuple(_cfunc_roots_8616(cfunc)),
        project,
        codegen,
        normalized_anonymous_stores,
        dirty_assignments=_collect_unique_dirty_assignment_rhs_8616(cfunc),
    )
    stats.anonymous_direct_store_classified_fact_count = anonymous_result.classified_count
    stats.anonymous_direct_store_materialized_count = anonymous_result.materialized_count
    stats.anonymous_direct_store_failure_count = anonymous_result.failure_count
    stats.classified_fact_count += anonymous_result.classified_count
    stats.materialized_count += anonymous_result.materialized_count
    stats.failure_count += anonymous_result.failure_count
    if anonymous_result.classified_count > 0 and anonymous_result.materialized_count == 0:
        raise PipelineHardError(
            "classified anonymous direct segmented-global stores were not materialized"
        )
    return normalized_anonymous_stores, anonymous_result


@cython.ccall
def materialize_direct_global_symbol_stores_from_evidence_8616(
    codegen: CodegenBoundary8616,
    direct_refs: object,
    *,
    direct_updates: object = (),
    direct_boolean_stores: object = (),
    direct_call_return_stores: object = (),
    anonymous_direct_stores: object = (),
    project: ProjectBoundary8616 | None = None,
    stats: SegmentedGlobalLoadStats8616 | None = None,
) -> cython.bint:
    """Materialize direct global stores from already-collected lowering evidence."""
    cfunc: object
    root: object

    if stats is None:
        stats = SegmentedGlobalLoadStats8616()
    cfunc = codegen.cfunc
    if cfunc is None:
        stats.record(SegmentedGlobalLoadDecision8616.REFUSED_NO_CFUNC)
        return False
    normalized_anonymous_stores, anonymous_result = _run_anonymous_direct_store_phase_8616(
        project,
        codegen,
        cfunc,
        anonymous_direct_stores,
        stats,
    )
    direct_refs = _merge_direct_global_symbol_refs_8616(
        direct_refs,
        _sidecar_free_dword_call_return_refs_8616(direct_call_return_stores),
    )
    changed = anonymous_result.changed
    for root in tuple(_cfunc_roots_8616(cfunc)):
        if not isinstance(root, CStatements):
            continue
        if _materialize_scalar_direct_global_call_return_carriers_8616(
            root,
            codegen,
            direct_call_return_stores,
            stats,
        ):
            changed = True
            _sync_cfunc_statement_roots_8616(cfunc, root)
    if not direct_refs:
        if not changed and not normalized_anonymous_stores:
            stats.record(SegmentedGlobalLoadDecision8616.REFUSED_NO_EVIDENCE)
        return changed
    direct_by_offset = {(item.offset & 0xFFFF, item.width): item for item in iter(direct_refs)}
    (
        direct_update_by_offset,
        direct_boolean_by_offset,
        direct_call_return_by_offset,
    ) = _direct_store_evidence_maps_8616(
        direct_updates, direct_boolean_stores, direct_call_return_stores
    )
    for root in tuple(_cfunc_roots_8616(cfunc)):
        root_changed = _materialize_direct_global_stores_in_root_8616(
            root,
            codegen,
            direct_by_offset,
            direct_update_by_offset,
            direct_boolean_by_offset,
            direct_call_return_by_offset,
            direct_call_return_stores,
            stats,
        )
        if root_changed:
            changed = True
            _sync_cfunc_statement_roots_8616(cfunc, root)
    return changed


@cython.dataclasses.dataclass
class _AnonymousDirectStoreRun8616:
    """Run state for anonymous direct segmented-global store materialization."""

    project: ProjectBoundary8616 | None
    codegen: CodegenBoundary8616
    evidence_items: object
    dirty_assignments: object
    by_ins_addr: object
    classified: object = field(default_factory=set)
    materialized: object = field(default_factory=set)
    visited_groups: object = field(default_factory=set)
    changed: cython.bint = False

    @cython.ccall
    def _access_expr_for_8616(self, evidence: DirectSegmentedGlobalStoreEvidence8616) -> object | None:
        """Build the direct segmented access expr for one store evidence."""
        if self.project is None:
            return None
        return _make_direct_segmented_global_access_expr_8616(
            self.project,
            self.codegen,
            offset=evidence.offset,
            width=evidence.width,
            space=evidence.space,
            source_insn=evidence.ins_addr,
            segment_value=evidence.segment_value,
            segment_source=evidence.segment_source,
        )

    def process_statements_8616(self, node: object) -> None:
        """Walk dynamic third-party C statement containers."""
        assignment: object
        identity: object
        ins_addr: object
        if id(node) in self.visited_groups:
            return
        self.visited_groups.add(id(node))
        dynamic_node = typing.cast(Any, node)
        try:
            statements = dynamic_node.statements
        except AttributeError:
            statements = None
        if isinstance(statements, list):
            index = 0
            while index < len(statements):
                statement = statements[index]
                assignment = _assignment_statement_8616(statement)
                ins_addr = _consistent_statement_ins_addr_8616(statement, assignment)
                candidates = self.by_ins_addr.get(ins_addr, ()) if ins_addr is not None else ()
                identity = (
                    _direct_global_lvalue_identity_8616(assignment.lhs)
                    if assignment is not None
                    else None
                )
                exact_wide = tuple(
                    item
                    for item in iter(candidates)
                    if operator.eq(identity, (item.offset & 0xFFFF, item.width))
                    or (
                        identity is not None
                        and operator.eq(identity[0], (item.offset & 0xFFFF))
                        and identity[1] > item.width
                        and assignment is not None
                        and (
                            isinstance(assignment.lhs, CFunctionCall)
                            or _wide_call_return_store_covers_anonymous_evidence_8616(
                                assignment,
                                item,
                            )
                        )
                    )
                )
                tagged_immediate = tuple(
                    item
                    for item in iter(candidates)
                    if assignment is not None
                    and isinstance(assignment.lhs, CUnaryOp)
                    and assignment.lhs.op == "Dereference"
                    and has_exact_store_projection_width_8616(assignment.lhs, item.width)
                    and item.immediate_value is not None
                    and operator.eq(_constant_int_8616(assignment.rhs), (item.immediate_value & ((1 << (item.width * 8)) - 1)))
                )
                if assignment is not None and len(tagged_immediate) == 1:
                    self._process_tagged_immediate_8616(assignment, tagged_immediate[0])
                    self.process_statements_8616(statement)
                    index += 1
                    continue
                if assignment is not None and len(exact_wide) == 1:
                    self._process_exact_wide_8616(assignment, exact_wide[0], identity)
                    self.process_statements_8616(statement)
                    index += 1
                    continue
                if (
                    assignment is not None
                    and index + 1 < len(statements)
                    and self._process_byte_pair_8616(statements, index, statement, assignment, identity, candidates)
                ):
                    index += 1
                    continue
                self.process_statements_8616(statement)
                index += 1
        _walk_statement_container_children_8616(node, self.process_statements_8616)

    @cython.ccall
    def _process_tagged_immediate_8616(
        self, assignment: CAssignment, evidence: DirectSegmentedGlobalStoreEvidence8616
    ) -> None:
        """Materialize an exact-width tagged immediate store."""
        replacement: object
        self.classified.add(evidence)
        replacement = self._access_expr_for_8616(evidence)
        if replacement is not None and evidence.immediate_value is not None:
            assignment.lhs = replacement
            assignment.rhs = CConstant(
                evidence.immediate_value & ((1 << (evidence.width * 8)) - 1),
                _type_for_width_8616(self.codegen, evidence.width),
                codegen=self.codegen,
            )
            self.materialized.add(evidence)
            self.changed = True

    @cython.ccall
    def _process_exact_wide_8616(
        self, assignment: CAssignment, evidence: DirectSegmentedGlobalStoreEvidence8616, identity: object
    ) -> None:
        """Materialize an exact-or-wide store covered by anonymous evidence."""
        projected_rhs: object
        replacement: object
        self.classified.add(evidence)
        if isinstance(assignment.rhs, CExpression):
            projected_rhs = project_pointer_storage_value_8616(
                self.codegen,
                assignment.rhs,
                evidence.width,
            )
            if projected_rhs is not None and projected_rhs is not assignment.rhs:
                assignment.rhs = projected_rhs
                self.changed = True
        if (
            identity is not None
            and identity[1] > evidence.width
            and not isinstance(assignment.lhs, CFunctionCall)
        ):
            self.materialized.add(evidence)
            return
        if evidence.immediate_value is not None:
            immediate_value = evidence.immediate_value & ((1 << (evidence.width * 8)) - 1)
            rhs_is_exact_scalar = (
                isinstance(assignment.rhs, CConstant)
                and assignment.rhs.reference_values is None
                and operator.eq(_constant_int_8616(assignment.rhs), immediate_value)
            )
            if not rhs_is_exact_scalar:
                assignment.rhs = CConstant(
                    immediate_value,
                    _type_for_width_8616(self.codegen, evidence.width),
                    codegen=self.codegen,
                )
                self.changed = True
        if _anonymous_direct_store_lvalue_matches_evidence_8616(
            self.project,
            assignment.lhs,
            evidence,
        ):
            self.materialized.add(evidence)
        elif self.project is not None:
            replacement = self._access_expr_for_8616(evidence)
            if replacement is not None:
                assignment.lhs = replacement
                self.materialized.add(evidence)
                self.changed = True

    def _process_byte_pair_8616(
        self,
        statements: object,
        index: cython.longlong,
        statement: object,
        assignment: object,
        identity: object,
        candidates: object,
    ) -> cython.bint:
        """Merge a proven adjacent byte-pair store into one word store."""
        high_assignment: object
        high_identity: object
        proven_immediate: object
        replacement: object
        word_source: object
        high_statement = statements[index + 1]
        high_assignment = _assignment_statement_8616(high_statement)
        high_ins_addr = _consistent_statement_ins_addr_8616(
            high_statement,
            high_assignment,
        )
        high_identity = (
            _direct_global_lvalue_identity_8616(high_assignment.lhs)
            if high_assignment is not None
            else None
        )
        unresolved_exact_instruction_pair = (
            assignment is not None
            and high_assignment is not None
            and identity is None
            and high_identity is None
            and isinstance(assignment.lhs, CUnaryOp)
            and assignment.lhs.op == "Dereference"
            and isinstance(high_assignment.lhs, CUnaryOp)
            and high_assignment.lhs.op == "Dereference"
        )
        pair_candidates = tuple(
            item
            for item in iter(candidates)
            if item.width == 2
            and operator.eq(high_ins_addr, item.ins_addr)
            and (
                (operator.eq(identity, (item.offset & 0xFFFF, 1))
                and operator.eq(high_identity, (((item.offset + 1) & 0xFFFF), 1)))
                or unresolved_exact_instruction_pair
            )
        )
        if high_assignment is None or len(pair_candidates) != 1:
            return False
        evidence = pair_candidates[0]
        self.classified.add(evidence)
        low_rhs = _resolve_anonymous_direct_store_byte_source_8616(
            assignment.rhs,
            self.dirty_assignments,
            self.codegen,
        )
        high_rhs = _resolve_anonymous_direct_store_byte_source_8616(
            high_assignment.rhs,
            self.dirty_assignments,
            self.codegen,
        )
        word_source = _word_source_for_byte_pair_store_8616(
            high_rhs,
            low_rhs,
            {},
        )
        proven_immediate = evidence.immediate_value
        immediate_source_safe = (
            proven_immediate is not None
            and not _rhs_has_obvious_side_effect_8616(low_rhs)
            and not _rhs_has_obvious_side_effect_8616(high_rhs)
        )
        if immediate_source_safe and proven_immediate is not None:
            rhs = CConstant(
                proven_immediate & 0xFFFF,
                _type_for_width_8616(self.codegen, evidence.width),
                codegen=self.codegen,
            )
        else:
            rhs = (
                word_source
                if word_source is not None
                and not _rhs_has_obvious_side_effect_8616(word_source)
                else _make_direct_global_word_store_rhs_from_byte_exprs_8616(
                    self.codegen,
                    low_rhs,
                    high_rhs,
                )
            )
        replacement = (
            self._access_expr_for_8616(evidence)
            if self.project is not None
            and (
                immediate_source_safe
                or (word_source is not None
                and not _rhs_has_obvious_side_effect_8616(word_source))
                or (_anonymous_direct_store_byte_source_is_safe_8616(low_rhs)
                and _anonymous_direct_store_byte_source_is_safe_8616(high_rhs))
            )
            else None
        )
        if replacement is not None:
            statements[index] = CAssignment(
                replacement,
                rhs,
                codegen=self.codegen,
                tags=_merged_statement_tags_8616(
                    statement,
                    assignment,
                    high_statement,
                    high_assignment,
                ),
            )
            del statements[index + 1]
            self.materialized.add(evidence)
            self.changed = True
            return True
        _seg_global_debug_log_8616(
            "[seg-global-anonymous-store-refused] "
            "ins_addr=%#x offset=%#x width=%d project=%s "
            "low=%s low_op=%r low_safe=%s low_repr=%s "
            "high=%s high_op=%r high_safe=%s high_repr=%s",
            evidence.ins_addr,
            evidence.offset & 0xFFFF,
            evidence.width,
            self.project is not None,
            _debug_source_8616(low_rhs),
            low_rhs.op if isinstance(low_rhs, CBinaryOp) else None,
            _anonymous_direct_store_byte_source_is_safe_8616(
                low_rhs
            ),
            _debug_c_repr_8616(low_rhs),
            _debug_source_8616(high_rhs),
            high_rhs.op if isinstance(high_rhs, CBinaryOp) else None,
            _anonymous_direct_store_byte_source_is_safe_8616(
                high_rhs
            ),
            _debug_c_repr_8616(high_rhs),
        )
        return False

def _materialize_anonymous_direct_segmented_global_stores_8616(
    roots: object,
    project: ProjectBoundary8616 | None,
    codegen: CodegenBoundary8616,
    evidence_items: object,
    *,
    dirty_assignments: object,
) -> _AnonymousDirectStoreMaterializationResult8616:
    """Materialize exact anonymous direct stores without inventing symbols."""
    ins_addr: object
    root: object

    if not evidence_items:
        return _AnonymousDirectStoreMaterializationResult8616(False, 0, 0, 0)
    by_ins_addr: dict[cython.longlong, tuple[DirectSegmentedGlobalStoreEvidence8616, ...]] = {}
    for ins_addr in sorted({item.ins_addr for item in iter(evidence_items)}):
        by_ins_addr[ins_addr] = tuple(
            item for item in iter(evidence_items) if operator.eq(item.ins_addr, ins_addr)
        )
    run = _AnonymousDirectStoreRun8616(
        project=project,
        codegen=codegen,
        evidence_items=evidence_items,
        dirty_assignments=dirty_assignments,
        by_ins_addr=by_ins_addr,
    )
    for root in roots:
        run.process_statements_8616(root)
    failure_count = max(len(run.classified) - len(run.materialized), 0)
    return _AnonymousDirectStoreMaterializationResult8616(
        run.changed,
        len(run.classified),
        len(run.materialized),
        failure_count,
    )



@cython.ccall
def _resolve_anonymous_direct_store_byte_source_8616(
    node: object,
    dirty_assignments: object,
    codegen: CodegenBoundary8616,
) -> object:
    """Resolve a unique dirty byte carrier without broad expression recovery."""

    resolved = _resolve_dirty_global_carrier_8616(node, dirty_assignments)
    if resolved is not node:
        return resolved
    if not isinstance(node, CBinaryOp) or node.op != "Shr":
        return node
    lhs = _resolve_dirty_global_carrier_8616(node.lhs, dirty_assignments)
    if lhs is node.lhs:
        return node
    return CBinaryOp("Shr", lhs, node.rhs, codegen=codegen)


@cython.ccall
def _anonymous_direct_store_byte_source_is_safe_8616(node: object) -> cython.bint:
    """Accept byte sources that can be joined without duplicating effects."""

    if _constant_int_8616(node) is not None:
        return True
    return _word_store_source_is_safe_8616(node) and not _rhs_has_obvious_side_effect_8616(node)


@cython.ccall
def _anonymous_segment_source_matches_8616(
    project: ProjectBoundary8616 | None,
    segment: object,
    evidence: DirectSegmentedGlobalStoreEvidence8616,
) -> cython.bint:
    """Recurse into a proven segment-source access for the segment argument."""
    source: object
    source = evidence.segment_source
    if source is None:
        return False
    return _anonymous_direct_store_lvalue_matches_evidence_8616(
        project,
        segment,
        DirectSegmentedGlobalStoreEvidence8616(
            offset=source.offset,
            width=source.size,
            space=source.space,
            ins_addr=evidence.ins_addr,
        ),
    )


@cython.ccall
def _anonymous_segment_variable_matches_space_8616(
    project: object,
    segment: object,
    evidence: DirectSegmentedGlobalStoreEvidence8616,
) -> cython.bint:
    """Match a register/variable segment argument against the evidence space."""
    runtime_name: object
    if not isinstance(segment, CVariable):
        return False
    runtime_name = runtime_segment_name_for_variable_8616(segment.variable)
    if runtime_name is not None:
        return bool(operator.eq(runtime_name, evidence.space.value))
    raw_name = segment.name or segment.variable.name
    if isinstance(raw_name, str) and operator.eq(raw_name.lower(), evidence.space.value):
        return True
    if project is None or not isinstance(segment.variable, SimRegisterVariable):
        return False
    reg = segment.variable.reg
    try:
        register_names = typing.cast(Any, project.arch).register_names
    except AttributeError:
        return False
    return isinstance(reg, int) and isinstance(register_names, dict) and operator.eq(register_names.get(reg), evidence.space.value)


@cython.ccall
def _anonymous_direct_store_lvalue_matches_evidence_8616(
    project: ProjectBoundary8616 | None,
    node: object,
    evidence: DirectSegmentedGlobalStoreEvidence8616,
) -> cython.bint:
    """Return whether an existing helper lvalue exactly replays store evidence."""
    helper: object

    if not isinstance(node, CFunctionCall):
        return False
    helper = _segment_load_helper_8616(node)
    if helper is None or operator.ne(helper.width, evidence.width):
        return False
    args = tuple(node.args or ())
    if len(args) != 2 or operator.ne(_constant_int_8616(args[1]), (evidence.offset & 0xFFFF)):
        return False
    segment = args[0]
    if evidence.segment_value is not None:
        return operator.eq(_constant_int_8616(segment), (evidence.segment_value & 0xFFFF))
    if evidence.segment_source is not None:
        return _anonymous_segment_source_matches_8616(project, segment, evidence)
    return _anonymous_segment_variable_matches_space_8616(project, segment, evidence)




def _sidecar_free_dword_call_return_refs_8616(
    evidence_items: object,
) -> tuple[DirectGlobalSymbolRef8616, ...]:
    """Create honest generic globals for exact binary-proven dword return stores."""
    return tuple(
        DirectGlobalSymbolRef8616(
            offset=evidence.offset & 0xFFFF,
            name=f"g_{evidence.offset & 0xFFFF:04X}",
            relative_disp=0,
            width=4,
            max_relative_disp=0,
        )
        for evidence in iter(evidence_items)
        if evidence.width == 4
    )


@cython.ccall
def _is_dword_carry_update_pair_8616(low: InsnSummary8616, high: InsnSummary8616) -> cython.bint:
    """Match ``add/adc`` or ``sub/sbb`` word direct-mem carry pairs."""
    expected_high_mnemonic: object

    low_mnemonic = str(low.mnemonic or "").lower()
    high_mnemonic = str(high.mnemonic or "").lower()
    expected_high_mnemonic = {"add": "adc", "sub": "sbb"}.get(low_mnemonic)
    if operator.ne(expected_high_mnemonic, high_mnemonic):
        return False
    return not (
        low.op0_kind != "direct_mem"
        or not isinstance(low.op0_value, int)
        or int(low.op0_size or 0) != 2
        or low.op1_kind != "imm"
        or not isinstance(low.op1_value, int)
        or high.op0_kind != "direct_mem"
        or not isinstance(high.op0_value, int)
        or int(high.op0_size or 0) != 2
        or high.op1_kind != "imm"
        or high.op1_value != 0
    )


@cython.ccall
def _sidecar_free_dword_update_refs_8616(
    summaries: object,
) -> tuple[DirectGlobalSymbolRef8616, ...]:
    """Recover generic dword identity from an exact low-word carry update."""
    high: object
    low: object
    offset: object
    dword_offsets: set[cython.longlong] = set()
    for low, high in itertools.pairwise(summaries):
        if not _is_dword_carry_update_pair_8616(low, high):
            continue
        low_op0, high_op0 = low.op0_value, high.op0_value
        if not isinstance(low_op0, int) or not isinstance(high_op0, int):
            continue
        low_offset = low_op0 & 0xFFFF
        if operator.ne((high_op0 & 0xFFFF), ((low_offset + 2) & 0xFFFF)):
            continue
        dword_offsets.add(low_offset)

    refs: list[DirectGlobalSymbolRef8616] = []
    for offset in sorted(dword_offsets):
        name = f"g_{offset:04X}"
        refs.extend(
            (
                DirectGlobalSymbolRef8616(offset, name, 0, 4, 0),
                DirectGlobalSymbolRef8616(offset, name, 0, 2, 2),
                DirectGlobalSymbolRef8616((offset + 2) & 0xFFFF, name, 2, 2, 2),
            )
        )
    return tuple(refs)


def collect_project_direct_global_width_evidence_8616(
    project: object,
    function: object,
) -> tuple[DirectGlobalStorageEvidenceBoundary8616, ...]:
    """Collect exact dword update and direct call-result extents."""
    summaries = _function_instruction_summaries_8616(project, function)
    update_refs = tuple(
        ref
        for ref in builtins.iter(_sidecar_free_dword_update_refs_8616(summaries))
        if ref.width >= 4 and ref.relative_disp == 0
    )
    instructions = _direct_global_update_ordered_insns_8616(project, function)
    call_result_facts = recover_direct_call_result_storage_facts_8616(
        _capstone_instruction_view_8616(instruction) for instruction in iter(instructions)
    )
    return (*update_refs, *call_result_facts)


@cython.ccall
def _project_direct_global_scalar_refs_8616(
    project: ProjectBoundary8616,
) -> tuple[DirectGlobalSymbolRef8616, ...]:
    """Create consistent generic scalar refs from project-wide wide extents."""
    layout: object
    evidence = collect_project_direct_global_object_layout_evidence_8616(
        project,
        (collect_project_direct_global_width_evidence_8616,),
    )
    if evidence.classified_fact_count > 0 and evidence.materialized_count == 0:
        raise PipelineHardError(
            "project direct-global facts classified without object materialization "
            f"raw={evidence.raw_fact_count} normalized={evidence.normalized_fact_count} "
            f"classified={evidence.classified_fact_count} failures={evidence.failure_count}"
        )

    refs: list[DirectGlobalSymbolRef8616] = []
    for layout in evidence.layouts:
        offset = layout.address.offset & 0xFFFF
        width = layout.address.size
        name = f"g_{offset:04X}"
        refs.append(DirectGlobalSymbolRef8616(offset, name, 0, width, 0))
        if width == 4:
            refs.extend(
                (
                    DirectGlobalSymbolRef8616(offset, name, 0, 2, 2),
                    DirectGlobalSymbolRef8616((offset + 2) & 0xFFFF, name, 2, 2, 2),
                )
            )
    return tuple(refs)


@cython.ccall
def _sidecar_free_project_direct_global_scalar_refs_8616(
    project: ProjectBoundary8616,
    cod_metadata: CodMetadataBoundary8616,
) -> object:
    """Use generic project identities only without stronger COD object refs."""
    if _cod_direct_global_refs_8616(cod_metadata):
        return ()
    return _project_direct_global_scalar_refs_8616(project)


def _materialized_sidecar_free_dword_update_refs_8616(
    codegen: CodegenBoundary8616,
    summaries: object,
) -> tuple[DirectGlobalSymbolRef8616, ...]:
    """Admit dword identity after update materialization and final structuring."""
    cfunc: object
    name: object
    ref: object
    candidate_refs = _sidecar_free_dword_update_refs_8616(summaries)
    if not candidate_refs:
        return ()
    low_word_names = {
        fact.offset: fact.name
        for fact in builtins.iter(global_storage_identity_facts_8616(codegen))
        if (
            fact.space is MemSpace.DS
            and fact.width == 2
            and fact.kind is StorageIdentityEvidenceKind8616.DIRECT_GLOBAL_UPDATE
        )
    }
    if not low_word_names:
        return ()
    cfunc = _codegen_cfunc_optional_8616(codegen)
    roots = tuple(_cfunc_roots_8616(cfunc)) if cfunc is not None else ()
    if not any(
        isinstance(node, CSwitchCase)
        for root in iter(roots)
        for node in builtins.iter(_iter_c_statement_nodes_8616(root))
    ):
        return ()
    refs: list[DirectGlobalSymbolRef8616] = []
    for ref in candidate_refs:
        base_offset = (ref.offset - ref.relative_disp) & 0xFFFF
        name = low_word_names.get(base_offset)
        if name is None:
            continue
        refs.append(
            DirectGlobalSymbolRef8616(
                offset=ref.offset,
                name=name,
                relative_disp=ref.relative_disp,
                width=ref.width,
                max_relative_disp=ref.max_relative_disp,
            )
        )
    return tuple(refs)


def _sidecar_free_boolean_store_refs_8616(
    evidence_items: object,
) -> tuple[DirectGlobalSymbolRef8616, ...]:
    """Create generic scalar identities from exact binary boolean-store facts."""
    identities = {
        (evidence.source_offset & 0xFFFF, evidence.source_width)
        for evidence in iter(evidence_items)
    }
    identities.update(
        (evidence.dest_offset & 0xFFFF, evidence.dest_width)
        for evidence in iter(evidence_items)
    )
    return tuple(
        DirectGlobalSymbolRef8616(
            offset=offset,
            name=f"g_{offset:04X}",
            relative_disp=0,
            width=width,
            max_relative_disp=0,
        )
        for offset, width in builtins.iter(sorted(identities))
        if width > 0
    )


@cython.ccall
def _materialize_scalar_direct_global_call_return_carriers_8616(
    root: CStatements,
    codegen: CodegenBoundary8616,
    evidence_items: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Reconnect standalone scalar calls to their binary-proven AX carriers.

    This path intentionally does not require a global symbol name.  Exact call
    and store instruction identities, destination storage, width, and register
    provenance prove the def-use edge.  Ambiguous calls or store carriers are
    refused without changing the structured C tree.
    """
    evidence: object

    if not evidence_items:
        return False
    changed = False
    for evidence in evidence_items:
        if evidence.width not in {1, 2}:
            continue
        call_sites = _standalone_call_sites_for_evidence_8616(root, evidence)
        carriers = _scalar_call_return_carriers_for_evidence_8616(root, codegen, evidence)
        if len(call_sites) != 1 or len(carriers) != 1:
            continue
        call_site = call_sites[0]
        call_site.statements.statements[call_site.index] = CAssignment(
            carriers[0],
            call_site.call,
            codegen=codegen,
            tags=_merged_statement_tags_8616(call_site.statement, call_site.call),
        )
        stats.direct_symbol_call_return_materialized_count += 1
        stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
        changed = True
    return changed


def _standalone_call_sites_for_evidence_8616(
    root: CStatements,
    evidence: DirectGlobalCallReturnStoreEvidence8616,
) -> tuple[_StandaloneCallSite8616, ...]:
    """Return exact standalone calls matching one binary callsite fact."""
    call: object
    index: object
    statement: object
    statements: object

    groups = [root]
    groups.extend(node for node in builtins.iter(_iter_c_nodes_deep_8616(root)) if isinstance(node, CStatements) and node is not root)
    matches: list[_StandaloneCallSite8616] = []
    for statements in groups:
        for index, statement in enumerate(statements.statements):
            call = _standalone_cfunction_call_8616(statement)
            if call is None:
                continue
            ins_addr = _consistent_statement_ins_addr_8616(statement, call)
            if operator.ne(ins_addr, evidence.source_call_ins_addr):
                continue
            if not _call_matches_direct_global_return_evidence_8616(call, evidence):
                continue
            matches.append(_StandaloneCallSite8616(statements, index, statement, call))
    return tuple(matches)


@cython.ccall
def _standalone_cfunction_call_8616(statement: object) -> CFunctionCall | None:
    """Return a call only when it is a complete standalone C statement."""

    if isinstance(statement, CFunctionCall):
        return statement
    if isinstance(statement, CExpressionStatement) and isinstance(statement.expr, CFunctionCall):
        return statement.expr
    return None


@cython.ccall
def _call_matches_direct_global_return_evidence_8616(
    call: CFunctionCall,
    evidence: DirectGlobalCallReturnStoreEvidence8616,
) -> cython.bint:
    """Match one call target without consulting symbols beyond typed evidence."""

    raw_target = call.callee_target
    has_binary_identity = (
        isinstance(raw_target, (int, CConstant)) or call.callee_func is not None
        or call.tags.get("inertia_target_addr_8616") is not None
    )
    if has_binary_identity:
        return evidence.source_call_target is not None and _call_target_matches_8616(
            call, evidence.source_call_target, _codegen_project_optional_8616(call.codegen),
        )
    call_name = _cfunction_call_name_8616(call)
    evidence_name = evidence.source_call_name.strip().lstrip("_")
    return call_name == evidence_name


@cython.ccall
def _collect_scalar_store_assignments_8616(
    root: CStatements,
    low_store_ins_addr: int | None,
) -> object:
    """Collect deduplicated assignments at the evidenced store instruction."""
    assignment: object
    node: object
    assignments: list[tuple[object, CAssignment]] = []
    seen_assignments: set[cython.longlong] = set()
    for node in _iter_c_nodes_deep_8616(root):
        assignment = _assignment_statement_8616(node)
        if assignment is None or id(assignment) in seen_assignments:
            continue
        seen_assignments.add(id(assignment))
        if operator.ne(_consistent_statement_ins_addr_8616(node, assignment), low_store_ins_addr):
            continue
        assignments.append((node, assignment))
    return assignments


@cython.ccall
def _classify_scalar_carrier_assignment_8616(
    project: ProjectBoundary8616,
    assignment: CAssignment,
    offset: cython.longlong,
    evidence: DirectGlobalCallReturnStoreEvidence8616,
    direct_candidates: object,
    low_byte_candidates: object,
    high_byte_candidates: object,
) -> None:
    """Classify one assignment's rhs into direct/split carrier buckets."""
    identity = _direct_global_lvalue_identity_8616(assignment.lhs)
    if identity == (offset, evidence.width) and isinstance(assignment.rhs, CVariable):
        register_name = _cvariable_register_name_8616(project, assignment.rhs)
        allowed_registers = {"al", "ax", "eax"} if evidence.width == 1 else {"ax", "eax"}
        if register_name in allowed_registers:
            direct_candidates.append(assignment.rhs)
        return
    if evidence.width != 2:
        return
    if identity == (offset, 1) and isinstance(assignment.rhs, CVariable):
        if _cvariable_register_name_8616(project, assignment.rhs) in {"ax", "eax"}:
            low_byte_candidates.append(assignment.rhs)
        return
    if identity == ((offset + 1) & 0xFFFF, 1):
        high_byte_candidates.append(assignment.rhs)


def _scalar_call_return_carriers_for_evidence_8616(
    root: CStatements,
    codegen: CodegenBoundary8616,
    evidence: DirectGlobalCallReturnStoreEvidence8616,
) -> object:
    """Return uniquely shaped AX carriers consumed by the evidenced store."""
    project: object
    _statement: object
    assignment: object
    low_carrier: object

    project = _codegen_project_optional_8616(codegen)
    if project is None:
        return ()
    assignments = _collect_scalar_store_assignments_8616(root, evidence.low_store_ins_addr)

    offset = evidence.offset & 0xFFFF
    direct_candidates: list[CVariable] = []
    low_byte_candidates: list[CVariable] = []
    high_byte_candidates: list[object] = []
    for _statement, assignment in assignments:
        _classify_scalar_carrier_assignment_8616(
            project,
            assignment,
            offset,
            evidence,
            direct_candidates,
            low_byte_candidates,
            high_byte_candidates,
        )

    split_candidates: list[CVariable] = []
    for low_carrier in low_byte_candidates:
        matching_high = tuple(
            high_rhs
            for high_rhs in iter(high_byte_candidates)
            if _is_high_byte_of_scalar_carrier_8616(high_rhs, low_carrier)
        )
        if len(matching_high) == 1:
            split_candidates.append(low_carrier)
    candidates = direct_candidates + split_candidates
    return tuple(candidates) if len(candidates) == 1 else ()


@cython.ccall
def _is_high_byte_of_scalar_carrier_8616(node: object, carrier: CVariable) -> cython.bint:
    """Return whether one expression is the exact high byte of a word carrier."""

    return (
        isinstance(node, CBinaryOp)
        and node.op in {"Shr", "RShift"}
        and _constant_int_8616(node.rhs) == 8
        and _same_c_expression_8616(node.lhs, carrier)
    )


def _consistent_statement_ins_addr_8616(*nodes: object) -> int | None:
    """Return one instruction tag shared by dynamic angr statement nodes."""

    addresses = {
        ins_addr
        for node in iter(nodes)
        if (ins_addr := _statement_ins_addr_8616(node)) is not None
    }
    if len(addresses) != 1:
        return None
    return next(iter(addresses))


def _merged_statement_tags_8616(*nodes: object) -> object:
    """Merge tags exposed by dynamic angr C nodes without losing call metadata."""
    node: object

    merged: dict[str, object] = {}
    for node in nodes:
        try:
            tags = typing.cast(_TaggedCNodeBoundary8616, node).tags
        except AttributeError:
            continue
        if isinstance(tags, dict):
            merged.update(tags)
    return merged


def _direct_call_return_store_tags_8616(
    evidence: DirectGlobalCallReturnStoreEvidence8616,
    *nodes: object,
) -> object:
    """Preserve the typed wide-store proof on a canonical assignment."""
    tags = _merged_statement_tags_8616(*nodes)
    tags["ins_addr"] = evidence.source_call_ins_addr
    tags[_DIRECT_CALL_RETURN_STORE_EVIDENCE_TAG_8616] = evidence
    return tags


@cython.ccall
def _wide_call_return_store_covers_anonymous_evidence_8616(
    assignment: CAssignment,
    evidence: DirectSegmentedGlobalStoreEvidence8616,
) -> cython.bint:
    """Prove that a canonical wide call-result store covers one raw store fact."""
    wide_evidence: object
    tags = assignment.tags
    if not isinstance(tags, dict):
        return False
    wide_evidence = tags.get(_DIRECT_CALL_RETURN_STORE_EVIDENCE_TAG_8616)
    if not isinstance(wide_evidence, DirectGlobalCallReturnStoreEvidence8616):
        return False
    if evidence.space is not MemSpace.DS or evidence.ins_addr not in wide_evidence.store_ins_addrs:
        return False
    wide_offsets = {
        (wide_evidence.offset + index) & 0xFFFF
        for index in range(wide_evidence.width)
    }
    required_offsets = {
        (evidence.offset + index) & 0xFFFF
        for index in range(evidence.width)
    }
    return required_offsets.issubset(wide_offsets)


@cython.ccall
def _with_replacement_tags_8616(source: object, replacement: CExpression) -> CExpression:
    """Preserve exact C-AST provenance across a Types/Lowering replacement."""
    replacement.tags = _merged_statement_tags_8616(source, replacement)
    return replacement


@cython.ccall
def _collect_nested_call_matches_8616(
    group: CStatements,
    evidence: DirectGlobalCallReturnStoreEvidence8616,
) -> object:
    """Collect standalone/assigned calls tagged to the evidenced call site."""
    assignment: object
    standalone_call: object
    index: object
    stmt: object
    call_matches: list[tuple[CStatements, cython.longlong, object, CFunctionCall]] = []
    for index, stmt in enumerate(group.statements):
        standalone_call = _standalone_cfunction_call_8616(stmt)
        if (
            standalone_call is not None
            and operator.eq(_consistent_statement_ins_addr_8616(stmt, standalone_call), evidence.source_call_ins_addr)
            and _call_matches_direct_global_return_evidence_8616(
                standalone_call,
                evidence,
            )
        ):
            call_matches.append((group, index, stmt, standalone_call))
            continue
        assignment = _assignment_statement_8616(stmt)
        if assignment is None:
            continue
        if (
            isinstance(assignment.rhs, CFunctionCall)
            and operator.eq(_consistent_statement_ins_addr_8616(
                stmt,
                assignment,
                assignment.rhs,
            ), evidence.source_call_ins_addr)
            and _call_matches_direct_global_return_evidence_8616(
                assignment.rhs,
                evidence,
            )
        ):
            call_matches.append((group, index, stmt, assignment.rhs))
    return call_matches


def _resolve_nested_store_match_8616(
    root: CStatements,
    group: CStatements,
    evidence: DirectGlobalCallReturnStoreEvidence8616,
    expected_store_addrs: object,
    expected_offsets: object,
    debug_enabled: cython.bint,
) -> object:
    """Resolve a contiguous proven store run in one nested group."""
    assignment: object
    identity: object
    index: object
    stmt: object
    matched_indices: list[cython.longlong] = []
    matched_store_addrs: set[cython.longlong] = set()
    tagged_assignment_indices: list[cython.longlong] = []
    tagged_assignment_addrs: set[cython.longlong] = set()
    covered_offsets: set[cython.longlong] = set()
    for index, stmt in enumerate(group.statements):
        assignment = _assignment_statement_8616(stmt)
        ins_addr = _statement_ins_addr_8616(stmt)
        if assignment is None or ins_addr not in expected_store_addrs:
            continue
        tagged_assignment_indices.append(index)
        tagged_assignment_addrs.add(ins_addr)
        identity = _direct_global_lvalue_identity_8616(assignment.lhs)
        if identity is None:
            continue
        offset, width = identity
        assignment_offsets = {
            (offset + byte_index) & 0xFFFF
            for byte_index in range(width)
        }
        if not assignment_offsets or not assignment_offsets.issubset(expected_offsets):
            continue
        matched_indices.append(index)
        matched_store_addrs.add(ins_addr)
        covered_offsets.update(assignment_offsets)
    if debug_enabled:
        log.warning(
            "[seg-global-call-return-group] statements=%d tagged=%s covered=%s expected=%s indices=%s",
            len(group.statements),
            tuple(hex(item) for item in builtins.iter(sorted(matched_store_addrs))),
            tuple(hex(item) for item in builtins.iter(sorted(covered_offsets))),
            tuple(hex(item) for item in builtins.iter(sorted(expected_offsets))),
            tuple(matched_indices),
        )
    if (
        matched_indices
        and operator.eq(matched_indices, list(range(matched_indices[0], matched_indices[-1] + 1)))
        and matched_store_addrs == expected_store_addrs
        and covered_offsets == expected_offsets
    ):
        store_indices = matched_indices
    elif (
        not matched_indices
        and tagged_assignment_indices
        and operator.eq(tagged_assignment_indices, list(
            range(
                tagged_assignment_indices[0],
                tagged_assignment_indices[-1] + 1,
            )
        ))
        and tagged_assignment_addrs == expected_store_addrs
    ):
        store_indices = tagged_assignment_indices
    else:
        store_indices = []
    if not store_indices:
        return None
    replacement_start = _dead_register_prefix_start_8616(
        root,
        group,
        store_indices[0],
        store_indices[-1],
    )
    return (group, replacement_start, store_indices[-1])


def _materialize_nested_direct_global_call_return_store_8616(
    root: CStatements,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    evidence_items: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Fold an evidenced call/store sequence split across straight-line statement groups.

    angr may place a call carrier and the immediately following AX/DX stores
    in separate nested ``CStatements`` nodes.  Machine instruction addresses
    and complete destination-byte coverage prove the connection; groups with
    control flow, calls, unrelated tagged instructions, or ambiguous matches
    are refused.
    """
    dword_ref: object
    lhs: object
    store_match: object
    evidence: object
    group: object

    groups = [root]
    groups.extend(node for node in builtins.iter(_iter_c_nodes_deep_8616(root)) if isinstance(node, CStatements) and node is not root)
    changed = False
    debug_enabled = bool(os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"))
    for evidence in evidence_items:
        dword_ref = direct_by_offset.get((evidence.offset & 0xFFFF, evidence.width))
        if dword_ref is None:
            continue
        call_matches: list[tuple[CStatements, cython.longlong, object, CFunctionCall]] = []
        store_matches: list[tuple[CStatements, cython.longlong, cython.longlong]] = []
        expected_store_addrs = set(evidence.store_ins_addrs)
        expected_offsets = {
            (evidence.offset + byte_index) & 0xFFFF
            for byte_index in range(evidence.width)
        }
        for group in groups:
            call_matches.extend(_collect_nested_call_matches_8616(group, evidence))
            store_match = _resolve_nested_store_match_8616(
                root,
                group,
                evidence,
                expected_store_addrs,
                expected_offsets,
                debug_enabled,
            )
            if store_match is not None:
                store_matches.append(store_match)
        if debug_enabled:
            log.warning(
                "[seg-global-call-return-match] call_matches=%d store_matches=%d evidence=%s",
                len(call_matches),
                len(store_matches),
                evidence,
            )
        if len(call_matches) != 1 or len(store_matches) != 1:
            continue
        call_group, call_index, call_statement, call = call_matches[0]
        store_group, store_start, store_end = store_matches[0]
        if call_group is store_group or not adjacent_straight_line_statements_8616(
            root, call_statement, store_group.statements[store_start],
        ):
            continue
        lhs = _make_direct_global_symbol_expr_8616(codegen, dword_ref, evidence.width)
        if lhs is None:
            continue
        canonical_assignment = CAssignment(
            lhs,
            call,
            codegen=codegen,
            tags=_direct_call_return_store_tags_8616(
                evidence,
                call_statement,
                call,
            ),
        )
        del call_group.statements[call_index]
        store_group.statements[store_start : store_end + 1] = [
            canonical_assignment
        ]
        stats.direct_symbol_materialized_count += 1
        stats.direct_symbol_store_materialized_count += 1
        stats.direct_symbol_call_return_materialized_count += 1
        stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
        changed = True
    return changed


@cython.ccall
def _dead_register_prefix_start_8616(
    root: CStatements,
    group: CStatements,
    store_start: cython.longlong,
    store_end: cython.longlong,
) -> cython.longlong:
    """Include only dead untagged register carriers preceding an exact store window."""
    assignment: object
    lhs_key: object
    start = store_start
    skipped_ids = {
        id(node)
        for stmt in iter(group.statements[store_start : store_end + 1])
        for node in iter((stmt, ) + tuple(_iter_c_nodes_deep_8616(stmt)))
    }
    while start > 0:
        candidate = group.statements[start - 1]
        if _statement_ins_addr_8616(candidate) is not None:
            break
        assignment = _assignment_statement_8616(candidate)
        if assignment is None or not isinstance(assignment.lhs, CVariable):
            break
        if not isinstance(assignment.lhs.variable, SimRegisterVariable):
            break
        lhs_key = _cvariable_key_8616(assignment.lhs)
        if lhs_key is None:
            break
        candidate_ids = {
            id(node)
            for node in iter((candidate, ) + tuple(_iter_c_nodes_deep_8616(candidate)))
        }
        if _cvariable_key_used_outside_ids_8616(
            root,
            skipped_ids | candidate_ids,
            lhs_key,
        ):
            break
        skipped_ids.update(candidate_ids)
        start -= 1
    return start


@cython.ccall
def _walk_statement_container_children_8616(
    node: object,
    visit: Callable[[object], None],
) -> None:
    """Visit optional children at the dynamic third-party angr C-AST boundary.

    Loop, conditional and switch containers expose different child slots;
    absent slots are not traversed. This traversal does not recover facts.
    """
    child: object
    default: object
    pairs: object
    _condition: object
    attr: object
    body: object
    for attr in ("body", "else_node", "initializer", "iterator", "iteration"):
        child = getattr(node, attr, None)
        if child is not None:
            visit(child)
    pairs = getattr(node, "condition_and_nodes", None)
    if pairs:
        for _condition, body in tuple(pairs):
            visit(body)
    if type(node).__name__ == "CSwitchCase":
        for body in _codegen_switch_case_bodies_8616(node):
            visit(body)
        default = getattr(node, "default", None)
        if default is not None:
            visit(default)


@cython.ccall
def _replace_matched_statements_in_tree_8616(
    root: object,
    try_match: Callable[[list[object], int], DwordUpdateMatch8616],
) -> cython.bint:
    """Walk dynamic codegen containers, replacing statements where try_match hits."""
    changed: list[cython.bint] = [False]
    _replace_matches_in_node_8616(root, try_match, changed)
    return changed[0]


@cython.ccall
def _replace_matches_in_node_8616(
    node: object,
    try_match: Callable[[list[object], int], DwordUpdateMatch8616],
    changed: object,
) -> None:
    """Rewrite matched statements then recurse into dynamic children.

    Dynamic boundary: third-party angr containers do not all own a statements
    list. Mutate only an observed list; other node variants retain their
    representation and pass through the declared child traversal.
    """
    match: object
    statements: object
    statements = getattr(node, "statements", None)
    if isinstance(statements, list):
        index = 0
        while index < len(statements):
            match = try_match(statements, index)
            if match is None:
                _replace_matches_in_node_8616(statements[index], try_match, changed)
                index += 1
                continue
            replacement, last_index = match
            statements[index] = replacement
            del statements[index + 1 : last_index + 1]
            changed[0] = True
        while index < len(statements):
            _replace_matches_in_node_8616(statements[index], try_match, changed)
            index += 1
    _replace_matches_in_node_children_8616(node, try_match, changed)


def _replace_matches_in_node_children_8616(
    node: object,
    try_match: Callable[[list[object], int], DwordUpdateMatch8616],
    changed: object,
) -> None:
    """Recurse into the dynamic container child surfaces."""
    _walk_statement_container_children_8616(
        node,
        lambda child: _replace_matches_in_node_8616(child, try_match, changed),
    )


def _materialize_direct_global_dword_update_from_low_word_high_bytes_8616(
    root: CStatements,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Rewrite dword update sequences across a dynamic boundary: angr codegen statement trees."""

    return _replace_matched_statements_in_tree_8616(
        root,
        lambda stmts, index: _match_direct_global_dword_update_from_low_word_high_bytes_8616(
            root,
            stmts,
            index,
            codegen,
            direct_by_offset,
            direct_update_by_offset,
            stats,
        ),
    )


def _materialize_direct_global_dword_update_from_scalar_preserve_8616(
    root: CStatements,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Rewrite scalar-preserve updates across a dynamic boundary: angr codegen statement trees."""

    return _replace_matched_statements_in_tree_8616(
        root,
        lambda stmts, index: _match_direct_global_dword_update_from_scalar_preserve_8616(
            root,
            stmts,
            index,
            codegen,
            direct_by_offset,
            direct_update_by_offset,
            stats,
        ),
    )


def _materialize_direct_global_dword_update_from_low_word_scalar_preserve_8616(
    root: CStatements,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Rewrite low-word scalar-preserve updates across a dynamic boundary: angr codegen statement trees."""

    return _replace_matched_statements_in_tree_8616(
        root,
        lambda stmts, index: _match_direct_global_dword_update_from_low_word_scalar_preserve_8616(
            root,
            stmts,
            index,
            codegen,
            direct_by_offset,
            direct_update_by_offset,
            stats,
        ),
    )


@cython.ccall
def _match_direct_global_dword_update_from_scalar_preserve_8616(
    root: CStatements,
    statements: object,
    index: cython.longlong,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> DwordUpdateMatch8616:
    assignment: object
    dword_ref: object
    high_ref: object
    lhs: object
    low_ref: object
    rhs_lhs: object
    scalar_identity: object
    update_candidates: object
    update_evidence: object
    upper_index: object
    assignment = _assignment_statement_8616(statements[index])
    if assignment is None:
        return None
    scalar_identity = _direct_global_lvalue_identity_8616(assignment.lhs)
    if scalar_identity is None:
        return None
    low_addr, width = scalar_identity
    if width != 4:
        return None
    dword_ref = direct_by_offset.get((low_addr & 0xFFFF, 4))
    low_ref = direct_by_offset.get((low_addr & 0xFFFF, 2))
    high_ref = direct_by_offset.get(((low_addr + 2) & 0xFFFF, 2))
    update_candidates = direct_update_by_offset.get((low_addr & 0xFFFF, 2), [])
    if dword_ref is None or low_ref is None or high_ref is None or not update_candidates:
        return None
    delta = _scalar_preserve_low_word_update_delta_8616(assignment.rhs, codegen, dword_ref)
    update_evidence = _direct_global_update_evidence_for_delta_8616(update_candidates, delta)
    if update_evidence is None:
        return None
    upper_index = _scalar_preserve_upper_word_store_index_8616(statements, index, codegen, dword_ref)
    if upper_index is None:
        return None
    last_index = _direct_global_dword_update_dependent_copy_window_end_8616(statements, index, upper_index)
    if not _direct_global_dword_update_gap_is_removable_8616(root, statements, index, last_index):
        return None
    lhs = _make_direct_global_symbol_expr_8616(codegen, dword_ref, 4)
    rhs_lhs = _make_direct_global_symbol_expr_8616(codegen, dword_ref, 4)
    if lhs is None or rhs_lhs is None:
        return None
    op = "Add" if int(update_evidence.delta) > 0 else "Sub"
    rhs = CBinaryOp(
        op,
        rhs_lhs,
        CConstant(abs(int(update_evidence.delta)), SimTypeLong(False), codegen=codegen),
        codegen=codegen,
    )
    stats.direct_symbol_materialized_count += 1
    stats.direct_symbol_store_materialized_count += 1
    stats.direct_symbol_update_materialized_count += 1
    stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
    return CAssignment(lhs, rhs, codegen=codegen, tags=assignment.tags), last_index


@cython.ccall
def _match_direct_global_dword_update_from_low_word_scalar_preserve_8616(
    root: CStatements,
    statements: object,
    index: cython.longlong,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> DwordUpdateMatch8616:
    dword_ref: object
    high_ref: object
    lhs: object
    low_assignment: object
    low_identity: object
    low_ref: object
    rhs_lhs: object
    update_candidates: object
    update_evidence: object
    upper_index: object
    low_assignment = _assignment_statement_8616(statements[index])
    if low_assignment is None:
        return None
    low_identity = _direct_global_lvalue_identity_8616(low_assignment.lhs)
    if low_identity is None:
        return None
    low_addr, low_width = low_identity
    if low_width != 2:
        return None
    dword_ref = direct_by_offset.get((low_addr & 0xFFFF, 4))
    low_ref = direct_by_offset.get((low_addr & 0xFFFF, 2))
    high_ref = direct_by_offset.get(((low_addr + 2) & 0xFFFF, 2))
    update_candidates = direct_update_by_offset.get((low_addr & 0xFFFF, 2), [])
    if dword_ref is None or low_ref is None or high_ref is None or not update_candidates:
        _debug_direct_dword_update_refusal_8616(
            "low_word_scalar_missing_evidence",
            low_assignment,
            low_addr=f"{low_addr:#x}",
            dword=bool(dword_ref),
            low=bool(low_ref),
            high=bool(high_ref),
            update=bool(update_candidates),
        )
        return None
    source_delta = _direct_global_word_update_expr_delta_8616(low_assignment.rhs)
    update_evidence = _direct_global_update_evidence_for_delta_8616(update_candidates, source_delta)
    if update_evidence is None:
        _debug_direct_dword_update_refusal_8616(
            "low_word_scalar_delta",
            low_assignment,
            low_addr=f"{low_addr:#x}",
            source_delta=source_delta,
        )
        return None
    upper_index = _scalar_preserve_upper_word_store_index_8616(statements, index, codegen, dword_ref)
    if upper_index is None:
        _debug_direct_dword_update_refusal_8616(
            "low_word_scalar_upper",
            low_assignment,
            low_addr=f"{low_addr:#x}",
        )
        return None
    last_index = _direct_global_dword_update_removable_window_end_8616(statements, upper_index)
    if not _direct_global_dword_update_gap_is_removable_8616(root, statements, index, last_index):
        _debug_direct_dword_update_refusal_8616(
            "low_word_scalar_gap",
            low_assignment,
            low_addr=f"{low_addr:#x}",
            upper_index=upper_index,
            last_index=last_index,
        )
        return None
    lhs = _make_direct_global_symbol_expr_8616(codegen, dword_ref, 4)
    rhs_lhs = _make_direct_global_symbol_expr_8616(codegen, dword_ref, 4)
    if lhs is None or rhs_lhs is None:
        return None
    op = "Add" if int(update_evidence.delta) > 0 else "Sub"
    rhs = CBinaryOp(
        op,
        rhs_lhs,
        CConstant(abs(int(update_evidence.delta)), SimTypeLong(False), codegen=codegen),
        codegen=codegen,
    )
    stats.direct_symbol_materialized_count += 1
    stats.direct_symbol_store_materialized_count += 1
    stats.direct_symbol_update_materialized_count += 1
    stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
    return CAssignment(lhs, rhs, codegen=codegen, tags=low_assignment.tags), last_index


@cython.ccall
def _direct_global_dword_update_dependent_copy_window_end_8616(
    statements: object,
    first_index: cython.longlong,
    seed_last_index: cython.longlong,
) -> cython.longlong:
    assignment: object
    stmt: object
    consumed_keys: set[object] = set()
    for stmt in statements[first_index + 1 : seed_last_index + 1]:
        assignment = _assignment_statement_8616(stmt)
        if assignment is None:
            continue
        consumed_keys.update(_copy_keys_8616(assignment.lhs))

    last_index = seed_last_index
    max_index = min(len(statements), seed_last_index + 96)
    for candidate_index in range(seed_last_index + 1, max_index):
        assignment = _assignment_statement_8616(statements[candidate_index])
        if assignment is None:
            break
        if _direct_global_lvalue_identity_8616(assignment.lhs) is not None:
            break
        lhs_keys = set(_copy_keys_8616(assignment.lhs))
        if not lhs_keys:
            break
        rhs = assignment.rhs
        if _rhs_has_obvious_side_effect_8616(rhs):
            break
        rhs_keys = _copy_keys_read_by_expr_8616(rhs)
        if not rhs_keys.intersection(consumed_keys):
            break
        consumed_keys.update(lhs_keys)
        last_index = candidate_index
    return last_index


@cython.ccall
def _copy_keys_read_by_expr_8616(node: object) -> object:
    child: object
    keys: set[object] = set()
    for child in _iter_c_nodes_deep_8616(node):
        keys.update(_copy_keys_8616(child))
    return keys


@cython.ccall
def _scalar_preserve_upper_word_store_index_8616(
    statements: object,
    index: cython.longlong,
    codegen: CodegenBoundary8616,
    dword_ref: DirectGlobalSymbolRef8616,
) -> int | None:
    """Return the last consecutive scalar write that preserves the updated low word."""
    assignment: object
    scalar: object
    scalar = _make_direct_global_symbol_expr_8616(codegen, dword_ref, 4)
    if scalar is None:
        return None
    matched_index: int | None = None
    max_index = min(len(statements), index + 96)
    for candidate_index in range(index + 1, max_index):
        assignment = _assignment_statement_8616(statements[candidate_index])
        if assignment is None:
            return matched_index
        lhs = assignment.lhs
        if _same_c_expression_8616(lhs, scalar):
            if not _scalar_preserves_low_word_8616(assignment.rhs, scalar):
                return matched_index
            matched_index = candidate_index
            continue
        if _direct_global_lvalue_identity_8616(lhs) is not None:
            return matched_index
    return matched_index


@cython.ccall
def _scalar_preserve_low_word_update_delta_8616(
    expr: object,
    codegen: CodegenBoundary8616,
    dword_ref: DirectGlobalSymbolRef8616,
) -> int | None:
    scalar: object
    scalar = _make_direct_global_symbol_expr_8616(codegen, dword_ref, 4)
    if scalar is None or not isinstance(expr, CBinaryOp) or expr.op != "Or":
        return None
    preserved, updated = expr.lhs, expr.rhs
    if not _scalar_preserves_high_word_8616(preserved, scalar):
        return None
    while isinstance(updated, CBinaryOp) and updated.op == "And" and _constant_int_8616(updated.rhs) == 0xFFFF:
        updated = updated.lhs
    while isinstance(updated, CTypeCast):
        updated = updated.expr
    return _direct_global_word_update_expr_delta_8616(updated)


@cython.ccall
def _scalar_preserves_high_word_8616(expr: object, scalar: object) -> cython.bint:
    return (
        isinstance(expr, CBinaryOp)
        and expr.op == "And"
        and _same_c_expression_8616(expr.lhs, scalar)
        and _constant_int_8616(expr.rhs) == 0xFFFF0000
    )


@cython.ccall
def _scalar_preserves_low_word_8616(expr: object, scalar: object) -> cython.bint:
    if not isinstance(expr, CBinaryOp) or expr.op != "Or":
        return False
    lhs = expr.lhs
    rhs = expr.rhs
    return (
        isinstance(lhs, CBinaryOp)
        and lhs.op == "And"
        and _same_c_expression_8616(lhs.lhs, scalar)
        and _constant_int_8616(lhs.rhs) == 0xFFFF
        and isinstance(rhs, CBinaryOp)
        and rhs.op == "Shl"
        and _constant_int_8616(rhs.rhs) == 16
    )


@cython.ccall
def _materialize_direct_global_boolean_stores_8616(
    root: CStatements,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_boolean_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> cython.bint:
    assignment: object
    candidates: object
    dest_ref: object
    evidence: object
    lhs: object
    lhs_identity: object
    source: object
    source_ref: object
    stmt: object
    consumed: set[DirectGlobalBooleanStoreEvidence8616] = set()
    changed = False
    if query_index is not None:
        query_index.require_root(root)

    nodes = query_index.nodes if query_index is not None else _iter_c_nodes_deep_8616(root)
    for stmt in nodes:
        assignment = _assignment_statement_8616(stmt)
        if assignment is None:
            continue
        lhs_identity = _direct_global_lvalue_identity_8616(assignment.lhs)
        if lhs_identity is None:
            continue
        dest_offset, dest_width = lhs_identity
        candidates = direct_boolean_by_offset.get((dest_offset & 0xFFFF, dest_width), ())
        if not candidates:
            continue
        stmt_ins_addr = _statement_ins_addr_8616(stmt)
        evidence = _select_direct_global_boolean_store_evidence_8616(candidates, consumed, stmt_ins_addr)
        if evidence is None:
            continue
        dest_ref = direct_by_offset.get((evidence.dest_offset & 0xFFFF, evidence.dest_width))
        source_ref = direct_by_offset.get((evidence.source_offset & 0xFFFF, evidence.source_width))
        if dest_ref is None or source_ref is None:
            continue
        lhs = _make_direct_global_symbol_expr_8616(codegen, dest_ref, evidence.dest_width)
        source = _make_direct_global_symbol_expr_8616(codegen, source_ref, evidence.source_width)
        if lhs is None or source is None:
            continue
        rhs = CBinaryOp(
            "CmpLT",
            source,
            CConstant(int(evidence.compare_value) & 0xFFFF, SimTypeShort(False), codegen=codegen),
            codegen=codegen,
        )
        assignment.lhs = lhs
        assignment.rhs = rhs
        carrier = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
        try:
            existing_carrier_addrs = carrier._inertia_consumed_direct_global_boolean_carrier_ins_addrs_8616
        except AttributeError:
            existing_carrier_addrs = frozenset()
        consumed_carrier_addrs: set[cython.longlong] = {
            address for address in iter(existing_carrier_addrs) if isinstance(address, int)
        }
        consumed_carrier_addrs.update(evidence.carrier_ins_addrs)
        carrier._inertia_consumed_direct_global_boolean_carrier_ins_addrs_8616 = (
            frozenset(consumed_carrier_addrs)
        )
        consumed.add(evidence)
        stats.direct_symbol_materialized_count += 1
        stats.direct_symbol_store_materialized_count += 1
        stats.direct_symbol_boolean_store_materialized_count += 1
        stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
        changed = True
    return changed


@cython.ccall
def _select_direct_global_boolean_store_evidence_8616(
    candidates: Iterable[DirectGlobalBooleanStoreEvidence8616],
    consumed: object,
    stmt_ins_addr: object,
) -> DirectGlobalBooleanStoreEvidence8616 | None:
    item: object
    available = [item for item in iter(candidates) if item not in consumed]
    if not available:
        return None
    if stmt_ins_addr is not None:
        for item in available:
            if operator.eq(item.store_ins_addr, stmt_ins_addr):
                return item
        return None
    if len(available) == 1:
        return available[0]
    without_addr = [item for item in iter(available) if item.store_ins_addr is None]
    return without_addr[0] if len(without_addr) == 1 else None


def _direct_global_boolean_assignment_evidence_8616(
    assignment: CAssignment,
    direct_boolean_by_offset: object,
) -> DirectGlobalBooleanStoreEvidence8616 | None:
    """Return exact instruction evidence for one direct-global assignment."""
    identity: object
    ins_addr: object
    identity = _direct_global_lvalue_identity_8616(assignment.lhs)
    if identity is None:
        return None
    ins_addr = _statement_ins_addr_8616(assignment)
    if ins_addr is None:
        return None
    matches = tuple(
        evidence
        for evidence in builtins.iter(direct_boolean_by_offset.get((identity[0] & 0xFFFF, identity[1]), ()))
        if operator.eq(evidence.store_ins_addr, ins_addr)
    )
    return matches[0] if len(matches) == 1 else None


@cython.ccall
def _direct_global_boolean_rhs_matches_evidence_8616(
    rhs: object,
    evidence: DirectGlobalBooleanStoreEvidence8616,
) -> cython.bint:
    """Return whether an RHS is the explicit comparison proven by evidence."""
    if not isinstance(rhs, CBinaryOp) or rhs.op != "CmpLT":
        return False
    source_identity = _direct_global_lvalue_identity_8616(rhs.lhs, access_kind=SegmentAccessKind.READ)
    return (
        source_identity == (evidence.source_offset & 0xFFFF, evidence.source_width)
        and operator.eq(_constant_int_8616(rhs.rhs), (evidence.compare_value & 0xFFFF))
    )


def _remove_duplicate_direct_global_boolean_store_artifacts_8616(
    root: CStatements,
    direct_boolean_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Remove duplicate C assignments for one exact binary boolean store."""
    changed = False

    def process_statements(node: object) -> None:
        """Walk the dynamic boundary: third-party angr C AST statement containers."""
        assignment: object
        statements: object
        nonlocal changed
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            canonical = {
                evidence
                for statement in iter(statements)
                if (assignment := _assignment_statement_8616(statement)) is not None
                and (evidence := _direct_global_boolean_assignment_evidence_8616(
                    assignment,
                    direct_boolean_by_offset,
                ))
                is not None
                and _direct_global_boolean_rhs_matches_evidence_8616(assignment.rhs, evidence)
            }
            index = 0
            while index < len(statements):
                statement = statements[index]
                assignment = _assignment_statement_8616(statement)
                evidence = (
                    _direct_global_boolean_assignment_evidence_8616(
                        assignment,
                        direct_boolean_by_offset,
                    )
                    if assignment is not None
                    else None
                )
                if (
                    assignment is not None
                    and evidence in canonical
                    and not _direct_global_boolean_rhs_matches_evidence_8616(assignment.rhs, evidence)
                    and not _rhs_has_obvious_side_effect_8616(assignment.rhs)
                ):
                    del statements[index]
                    stats.direct_symbol_materialized_count += 1
                    stats.direct_symbol_store_materialized_count += 1
                    stats.direct_symbol_boolean_store_materialized_count += 1
                    stats.direct_symbol_boolean_duplicate_pruned_count += 1
                    stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
                    changed = True
                    continue
                process_statements(statement)
                index += 1
            return
        _walk_statement_container_children_8616(node, process_statements)

    process_statements(root)
    return changed


def _remove_direct_global_boolean_store_high_byte_merges_8616(
    root: CStatements,
    direct_boolean_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    changed = False

    def process_statements(node: object) -> None:
        """Walk a dynamic boundary: angr codegen statement-node attributes."""
        assignment: object
        delete_index: object
        identity: object
        statements: object

        nonlocal changed
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            index = 0
            while index < len(statements):
                assignment = _assignment_statement_8616(statements[index])
                if assignment is None:
                    process_statements(statements[index])
                    index += 1
                    continue
                identity = _direct_global_lvalue_identity_8616(assignment.lhs)
                if identity is None or not direct_boolean_by_offset.get((identity[0] & 0xFFFF, identity[1])):
                    process_statements(statements[index])
                    index += 1
                    continue
                delete_index = _direct_global_boolean_store_high_byte_merge_index_8616(
                    statements,
                    index,
                    identity,
                    assignment.lhs,
                )
                if delete_index is None:
                    process_statements(statements[index])
                    index += 1
                    continue
                del statements[delete_index]
                stats.direct_symbol_materialized_count += 1
                stats.direct_symbol_store_materialized_count += 1
                stats.direct_symbol_boolean_store_materialized_count += 1
                stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
                changed = True
                process_statements(statements[index])
                index += 1
            return
        _walk_statement_container_children_8616(node, process_statements)

    process_statements(root)
    return changed


@cython.ccall
def _direct_global_boolean_store_high_byte_merge_index_8616(
    statements: object,
    index: cython.longlong,
    identity: object,
    lhs: object,
) -> int | None:
    assignment: object
    candidate_identity: object
    max_index = min(len(statements), index + 16)
    for candidate_index in range(index + 1, max_index):
        assignment = _assignment_statement_8616(statements[candidate_index])
        if assignment is None:
            return None
        candidate_lhs = assignment.lhs
        candidate_identity = _direct_global_lvalue_identity_8616(candidate_lhs)
        if candidate_identity is None:
            if _rhs_has_obvious_side_effect_8616(assignment.rhs):
                return None
            if not _copy_keys_8616(candidate_lhs):
                return None
            continue
        if operator.ne(candidate_identity, identity):
            return None
        if _direct_global_boolean_high_byte_merge_rhs_8616(assignment.rhs, lhs):
            return candidate_index
        return None
    return None


@cython.ccall
def _direct_global_boolean_high_byte_merge_rhs_8616(rhs: object, global_lvalue: object) -> cython.bint:
    high_part: object
    low_part: object
    if not isinstance(rhs, CBinaryOp) or rhs.op != "Or":
        return False
    pairs = ((rhs.lhs, rhs.rhs), (rhs.rhs, rhs.lhs))
    for low_part, high_part in pairs:
        if not _direct_global_boolean_low_preserving_part_8616(low_part, global_lvalue):
            continue
        if _direct_global_boolean_high_byte_part_8616(high_part):
            return True
    return False


def _direct_global_boolean_low_preserving_part_8616(node: object, global_lvalue: object) -> cython.bint:
    if not isinstance(node, CBinaryOp) or node.op != "And":
        return False
    pairs = ((node.lhs, node.rhs), (node.rhs, node.lhs))
    return any(_same_c_expression_8616(value, global_lvalue) and _constant_int_8616(mask) == 0xFF for value, mask in iter(pairs))


@cython.ccall
def _direct_global_boolean_high_byte_part_8616(node: object) -> cython.bint:
    if not isinstance(node, CBinaryOp) or node.op != "Shl":
        return False
    return _constant_int_8616(node.rhs) == 8


def _materialize_direct_global_dword_update_preserving_carriers_8616(
    root: CStatements,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    changed = False

    def process_statements(node: object) -> None:
        """Walk a dynamic boundary: angr codegen statement-node attributes."""
        match: object
        statements: object
        delete_index: object

        nonlocal changed
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            index = 0
            while index < len(statements):
                match = _match_direct_global_dword_update_preserving_carriers_8616(
                    statements,
                    index,
                    codegen,
                    direct_by_offset,
                    direct_update_by_offset,
                    stats,
                )
                if match is None:
                    process_statements(statements[index])
                    index += 1
                    continue
                replacement, delete_indices = match
                statements[index] = replacement
                for delete_index in sorted(delete_indices, reverse=True):
                    del statements[delete_index]
                changed = True
            while index < len(statements):
                process_statements(statements[index])
                index += 1
        _walk_statement_container_children_8616(node, process_statements)

    process_statements(root)
    return changed


@cython.ccall
def _dword_update_refs_8616(
    direct_by_offset: object,
    direct_update_by_offset: object,
    low_addr: cython.longlong,
) -> tuple[
    DirectGlobalSymbolRef8616 | None,
    DirectGlobalSymbolRef8616 | None,
    DirectGlobalSymbolRef8616 | None,
    list[DirectGlobalUpdateEvidence8616],
]:
    """Resolve the low/high/dword refs and update candidates for one address."""
    dword_ref: object
    high_ref: object
    low_ref: object
    update_candidates: object
    low_ref = direct_by_offset.get((low_addr & 0xFFFF, 2))
    high_ref = direct_by_offset.get(((low_addr + 2) & 0xFFFF, 2))
    dword_ref = direct_by_offset.get((low_addr & 0xFFFF, 4))
    update_candidates = direct_update_by_offset.get((low_addr & 0xFFFF, 2), [])
    return low_ref, high_ref, dword_ref, update_candidates


@cython.ccall
def _dword_update_ref_gate_8616(
    low_ref: DirectGlobalSymbolRef8616,
    high_ref: DirectGlobalSymbolRef8616,
    dword_ref: DirectGlobalSymbolRef8616,
) -> object:
    """Return (reason, debug kwargs) when the refs fail the dword-update gate."""
    low_is_dword_base = int(low_ref.relative_disp) == 0 and operator.eq(int(dword_ref.offset), int(low_ref.offset))
    if not low_is_dword_base and operator.ne(_sanitize_identifier_8616(low_ref.name), _sanitize_identifier_8616(high_ref.name)):
        return "name_mismatch_high", {"low": low_ref.name, "high": high_ref.name}
    if (
        not low_is_dword_base
        and operator.ne(_sanitize_identifier_8616(low_ref.name), _sanitize_identifier_8616(dword_ref.name))
    ):
        return "name_mismatch_dword", {"low": low_ref.name, "dword": dword_ref.name}
    if int(low_ref.relative_disp) != 0 or int(high_ref.relative_disp) != 2:
        return "relative_disp", {"low": low_ref.relative_disp, "high": high_ref.relative_disp}
    return None


@cython.ccall
def _dword_update_replacement_8616(
    codegen: CodegenBoundary8616,
    dword_ref: DirectGlobalSymbolRef8616,
    update_evidence: DirectGlobalUpdateEvidence8616,
    low_assignment: CAssignment,
    stats: SegmentedGlobalLoadStats8616,
) -> CAssignment | None:
    """Build the canonical dword update assignment for a proven match."""
    lhs: object
    rhs_lhs: object
    lhs = _make_direct_global_symbol_expr_8616(codegen, dword_ref, 4)
    if lhs is None:
        return None
    rhs_lhs = _make_direct_global_symbol_expr_8616(codegen, dword_ref, 4)
    if rhs_lhs is None:
        return None
    op = "Add" if int(update_evidence.delta) > 0 else "Sub"
    rhs = CBinaryOp(
        op,
        rhs_lhs,
        CConstant(abs(int(update_evidence.delta)), SimTypeLong(False), codegen=codegen),
        codegen=codegen,
    )
    stats.direct_symbol_materialized_count += 1
    stats.direct_symbol_store_materialized_count += 1
    stats.direct_symbol_update_materialized_count += 1
    stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
    return CAssignment(lhs, rhs, codegen=codegen, tags=low_assignment.tags)


@cython.ccall
def _match_direct_global_dword_update_preserving_carriers_8616(
    statements: object,
    index: cython.longlong,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> object:
    assignment: object
    dword_ref: object
    high_ref: object
    low_assignment: object
    low_identity: object
    low_ref: object
    match_window: object
    update_evidence: object
    low_assignment = _assignment_statement_8616(statements[index])
    if low_assignment is None:
        return None
    low_identity = _direct_global_lvalue_identity_8616(low_assignment.lhs)
    if low_identity is None:
        return None
    low_addr, low_width = low_identity
    if low_width != 2:
        return None
    low_ref, high_ref, dword_ref, update_candidates = _dword_update_refs_8616(
        direct_by_offset, direct_update_by_offset, low_addr
    )
    if low_ref is None or high_ref is None or dword_ref is None or not update_candidates:
        return None
    if _dword_update_ref_gate_8616(low_ref, high_ref, dword_ref) is not None:
        return None
    source_delta = _direct_global_word_update_expr_delta_8616(low_assignment.rhs)
    update_evidence = _direct_global_update_evidence_for_delta_8616(update_candidates, source_delta)
    if update_evidence is None:
        return None
    match_window = _direct_global_dword_update_high_byte_window_8616(statements, index, low_addr)
    if match_window is None:
        return None
    high_low_index, high_high_index = match_window
    assignment = _dword_update_replacement_8616(
        codegen, dword_ref, update_evidence, low_assignment, stats
    )
    if assignment is None:
        return None
    return assignment, (high_low_index, high_high_index)


@cython.ccall
def _match_low_word_dword_update_tail_8616(
    root: CStatements,
    statements: object,
    index: cython.longlong,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
    low_word_stmt: object,
    low_assignment: CAssignment,
    low_addr: cython.longlong,
    dword_ref: DirectGlobalSymbolRef8616,
    update_evidence: DirectGlobalUpdateEvidence8616,
) -> DwordUpdateMatch8616:
    """Resolve the store window and emit the canonical dword update."""
    assignment: object
    match_window: object
    upper_word_match: object
    match_window = _direct_global_dword_update_high_byte_window_8616(statements, index, low_addr)
    if match_window is None:
        upper_word_match = _match_direct_global_dword_update_from_low_word_upper_word_8616(
            root,
            statements,
            index,
            codegen,
            direct_by_offset,
            direct_update_by_offset,
            stats,
            low_addr,
        )
        if upper_word_match is not None:
            return upper_word_match
        _debug_direct_dword_update_refusal_8616("window", low_word_stmt, low_addr=f"{low_addr:#x}")
        return None
    high_low_index, high_high_index = match_window
    last_index = _direct_global_dword_update_removable_window_end_8616(statements, high_high_index)
    if not _direct_global_dword_update_gap_is_removable_8616(root, statements, index, last_index):
        _debug_direct_dword_update_refusal_8616(
            "gap_live",
            low_word_stmt,
            high_low_index=high_low_index,
            high_high_index=high_high_index,
            last_index=last_index,
        )
        return None
    assignment = _dword_update_replacement_8616(
        codegen, dword_ref, update_evidence, low_assignment, stats
    )
    if assignment is None:
        return None
    return assignment, last_index


def _match_direct_global_dword_update_from_low_word_high_bytes_8616(
    root: CStatements,
    statements: object,
    index: cython.longlong,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> DwordUpdateMatch8616:
    byte_match: object
    dword_ref: object
    gate_failure: object
    high_ref: object
    low_assignment: object
    low_identity: object
    low_ref: object
    update_evidence: object
    low_word_stmt = statements[index]
    low_assignment = _assignment_statement_8616(low_word_stmt)
    if low_assignment is None:
        _debug_direct_dword_update_refusal_8616("not_assignment", low_word_stmt)
        return None
    low_identity = _direct_global_lvalue_identity_8616(low_assignment.lhs)
    if low_identity is None:
        _debug_direct_dword_update_refusal_8616(
            "low_lvalue_shape",
            low_word_stmt,
            low_lvalue=_debug_lvalue_8616(low_assignment.lhs),
        )
        return None
    low_addr, low_width = low_identity
    if low_width == 1:
        byte_match = _match_direct_global_dword_update_from_low_word_upper_word_8616(
            root,
            statements,
            index,
            codegen,
            direct_by_offset,
            direct_update_by_offset,
            stats,
            low_addr,
        )
        if byte_match is not None:
            return byte_match
    if low_width != 2:
        _debug_direct_dword_update_refusal_8616("low_width", low_word_stmt, low_addr=f"{low_addr:#x}", width=low_width)
        return None
    low_ref, high_ref, dword_ref, update_candidates = _dword_update_refs_8616(
        direct_by_offset, direct_update_by_offset, low_addr
    )
    if low_ref is None or high_ref is None or dword_ref is None or not update_candidates:
        _debug_direct_dword_update_refusal_8616(
            "missing_evidence",
            low_word_stmt,
            low_addr=f"{low_addr:#x}",
            low=low_ref is not None,
            high=high_ref is not None,
            dword=dword_ref is not None,
            update=bool(update_candidates),
        )
        return None
    gate_failure = _dword_update_ref_gate_8616(low_ref, high_ref, dword_ref)
    if gate_failure is not None:
        reason, debug_kwargs = gate_failure
        _debug_direct_dword_update_refusal_8616(reason, low_word_stmt, **debug_kwargs)
        return None
    source_delta = _direct_global_word_update_expr_delta_8616(low_assignment.rhs)
    update_evidence = _direct_global_update_evidence_for_delta_8616(update_candidates, source_delta)
    if update_evidence is None:
        _debug_direct_dword_update_refusal_8616(
            "delta",
            low_word_stmt,
            source_delta=source_delta,
            evidence_delta=tuple(item.delta for item in iter(update_candidates)),
        )
        return None
    return _match_low_word_dword_update_tail_8616(
        root,
        statements,
        index,
        codegen,
        direct_by_offset,
        direct_update_by_offset,
        stats,
        low_word_stmt,
        low_assignment,
        low_addr,
        dword_ref,
        update_evidence,
    )


def _match_direct_global_dword_update_from_low_word_upper_word_8616(
    root: CStatements,
    statements: object,
    index: cython.longlong,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
    low_addr: cython.longlong,
) -> DwordUpdateMatch8616:
    """Fold low-word updates plus upper-word carry stores.

    Some VEX/AST shapes expose ``add/sub word ptr [global], imm`` as a base
    lvalue rendered like ``global[0]``, followed by an upper-word carry store
    instead of separate high-byte stores. The instruction-summary update fact
    is still word-sized; without it this matcher refuses the shape as too weak
    to widen to a dword update.
    """
    dword_ref: object
    high_ref: object
    lhs: object
    low_assignment: object
    low_ref: object
    rhs_lhs: object
    update_candidates: object
    update_evidence: object
    upper_index: object
    low_assignment = _assignment_statement_8616(statements[index])
    if low_assignment is None:
        return None
    low_addr &= 0xFFFF
    low_ref = direct_by_offset.get((low_addr, 2))
    high_ref = direct_by_offset.get(((low_addr + 2) & 0xFFFF, 2))
    dword_ref = direct_by_offset.get((low_addr, 4))
    update_candidates = direct_update_by_offset.get((low_addr, 2), [])
    if low_ref is None or high_ref is None or dword_ref is None or not update_candidates:
        _debug_direct_dword_update_refusal_8616(
            "low_word_upper_missing_evidence",
            statements[index],
            low_addr=f"{low_addr:#x}",
            low=low_ref is not None,
            high=high_ref is not None,
            dword=dword_ref is not None,
            update=bool(update_candidates),
        )
        return None
    low_is_dword_base = int(low_ref.relative_disp) == 0 and operator.eq(int(dword_ref.offset), int(low_ref.offset))
    if not low_is_dword_base:
        _debug_direct_dword_update_refusal_8616("low_word_upper_not_dword_base", statements[index], low=low_ref.name)
        return None
    if int(high_ref.relative_disp) != 2:
        _debug_direct_dword_update_refusal_8616(
            "low_word_upper_high_relative_disp",
            statements[index],
            high=high_ref.relative_disp,
        )
        return None
    source_delta = _direct_global_word_update_expr_delta_8616(low_assignment.rhs)
    update_evidence = _direct_global_update_evidence_for_delta_8616(update_candidates, source_delta)
    if update_evidence is None:
        _debug_direct_dword_update_refusal_8616(
            "low_word_upper_delta",
            statements[index],
            source_delta=source_delta,
            evidence_delta=tuple(item.delta for item in iter(update_candidates)),
        )
        return None
    upper_index = _direct_global_dword_update_upper_word_window_8616(statements, index, low_addr)
    if upper_index is None:
        _debug_direct_dword_update_refusal_8616("low_word_upper_window", statements[index], low_addr=f"{low_addr:#x}")
        return None
    last_index = _direct_global_dword_update_removable_window_end_8616(statements, upper_index)
    if not _direct_global_dword_update_gap_is_removable_8616(root, statements, index, last_index):
        _debug_direct_dword_update_refusal_8616(
            "low_word_upper_gap_live",
            statements[index],
            upper_index=upper_index,
            last_index=last_index,
        )
        return None
    lhs = _make_direct_global_symbol_expr_8616(codegen, dword_ref, 4)
    rhs_lhs = _make_direct_global_symbol_expr_8616(codegen, dword_ref, 4)
    if lhs is None or rhs_lhs is None:
        return None
    op = "Add" if int(update_evidence.delta) > 0 else "Sub"
    rhs = CBinaryOp(
        op,
        rhs_lhs,
        CConstant(abs(int(update_evidence.delta)), SimTypeLong(False), codegen=codegen),
        codegen=codegen,
    )
    stats.direct_symbol_materialized_count += 1
    stats.direct_symbol_store_materialized_count += 1
    stats.direct_symbol_update_materialized_count += 1
    stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
    return CAssignment(lhs, rhs, codegen=codegen, tags=low_assignment.tags), last_index


@cython.ccall
def _direct_global_dword_update_upper_word_window_8616(
    statements: object,
    index: cython.longlong,
    low_addr: cython.longlong,
) -> int | None:
    assignment: object
    identity: object
    upper_addr = (low_addr + 2) & 0xFFFF
    max_index = min(len(statements), index + 96)
    for candidate_index in range(index + 1, max_index):
        assignment = _assignment_statement_8616(statements[candidate_index])
        if assignment is None:
            _debug_direct_dword_update_refusal_8616(
                "low_word_upper_window_non_assignment",
                statements[candidate_index],
                candidate_index=candidate_index,
            )
            return None
        identity = _direct_global_lvalue_identity_8616(assignment.lhs)
        if identity is None:
            continue
        addr, width = identity
        addr &= 0xFFFF
        if operator.eq(addr, (low_addr & 0xFFFF)):
            _debug_direct_dword_update_refusal_8616(
                "low_word_upper_window_low_rewrite",
                statements[candidate_index],
                candidate_index=candidate_index,
                addr=f"{addr:#x}",
                width=width,
            )
            return None
        if addr == upper_addr and width in {1, 2}:
            return candidate_index
        if _direct_global_lvalue_identity_8616(assignment.lhs) is not None:
            return None
    return None


def _seg_global_debug_log_8616(fmt: object, *args: object) -> None:
    """Emit an opt-in segmented-global debug line."""
    if not os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"):
        return
    log.warning(fmt, *args)


def _debug_direct_dword_update_refusal_8616(reason: object, stmt: object, **fields: object) -> None:
    """Log an opt-in dword refusal without filtering by sample-specific names."""
    if not os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"):
        return
    rendered = _debug_c_repr_8616(stmt)
    extras = " ".join(f"{key}={value}" for key, value in builtins.iter(sorted(tuple(fields.items()))))
    log.warning("[seg-global-dword-update] refused reason=%s %s stmt=%s", reason, extras, rendered)


@cython.ccall
def _debug_c_repr_8616(node: object) -> object:
    render: object
    rendered = type(node).__name__ if node is not None else "None"
    with contextlib.suppress(Exception):
        if node is None:
            return rendered
        # Dynamic boundary: angr codegen nodes expose c_repr() at runtime.
        render = getattr(node, "c_repr", None)
        if callable(render):
            rendered = str(render())
    return rendered


@cython.ccall
def _direct_global_dword_update_high_byte_window_8616(
    statements: object,
    index: cython.longlong,
    low_addr: cython.longlong,
) -> object:
    assignment: object
    high_low_index: object
    identity: object
    high_low_addr = (low_addr + 2) & 0xFFFF
    high_high_addr = (low_addr + 3) & 0xFFFF
    high_low_index = None
    max_index = min(len(statements), index + 96)
    for candidate_index in range(index + 1, max_index):
        assignment = _assignment_statement_8616(statements[candidate_index])
        if assignment is None:
            _debug_direct_dword_update_refusal_8616(
                "window_non_assignment",
                statements[candidate_index],
                candidate_index=candidate_index,
            )
            return None
        identity = _direct_global_lvalue_identity_8616(assignment.lhs)
        if identity is None:
            continue
        addr, width = identity
        addr &= 0xFFFF
        if operator.eq(addr, (low_addr & 0xFFFF)):
            _debug_direct_dword_update_refusal_8616(
                "window_low_rewrite",
                statements[candidate_index],
                candidate_index=candidate_index,
                addr=f"{addr:#x}",
                width=width,
            )
            return None
        if width != 1:
            continue
        if addr == high_low_addr:
            high_low_index = candidate_index
            continue
        if addr == high_high_addr:
            return (high_low_index, candidate_index) if high_low_index is not None else None
    _debug_direct_dword_update_refusal_8616(
        "window_exhausted",
        statements[index],
        high_low_index=high_low_index,
        max_index=max_index,
    )
    return None


@cython.ccall
def _direct_global_dword_update_removable_window_end_8616(
    statements: object,
    high_high_index: cython.longlong,
) -> cython.longlong:
    assignment: object
    last_index = high_high_index
    # MS C 16-bit arithmetic commonly emits a long, pure flag-reconstruction
    # suffix after a split dword update.  The later liveness gate below proves
    # these carriers do not escape before we remove them.
    max_index = min(len(statements), high_high_index + 160)
    for candidate_index in range(high_high_index + 1, max_index):
        assignment = _assignment_statement_8616(statements[candidate_index])
        if assignment is None:
            _seg_global_debug_log_8616(
                "[seg-global-dword-update] removable-window stop non-assignment index=%d stmt=%s",
                candidate_index,
                _debug_c_repr_8616(statements[candidate_index]),
            )
            break
        if _direct_global_lvalue_identity_8616(assignment.lhs) is not None:
            _seg_global_debug_log_8616(
                "[seg-global-dword-update] removable-window stop direct-global-lhs index=%d stmt=%s",
                candidate_index,
                _debug_c_repr_8616(statements[candidate_index]),
            )
            break
        if not _copy_keys_8616(assignment.lhs):
            _seg_global_debug_log_8616(
                "[seg-global-dword-update] removable-window stop untracked-lhs index=%d stmt=%s",
                candidate_index,
                _debug_c_repr_8616(statements[candidate_index]),
            )
            break
        if _rhs_has_obvious_side_effect_8616(assignment.rhs):
            _seg_global_debug_log_8616(
                "[seg-global-dword-update] removable-window stop side-effect index=%d stmt=%s",
                candidate_index,
                _debug_c_repr_8616(statements[candidate_index]),
            )
            break
        last_index = candidate_index
    return last_index


def _direct_global_dword_update_gap_is_removable_8616(
    _root: CStatements,
    statements: object,
    first_index: cython.longlong,
    last_index: cython.longlong,
) -> cython.bint:
    assignment: object
    key: object
    stmt: object
    consumed = statements[first_index : last_index + 1]
    consumed_ids = {id(stmt) for stmt in iter(consumed)}
    for stmt in consumed:
        consumed_ids.update(id(child) for child in builtins.iter(_iter_c_nodes_deep_8616(stmt)))
    assigned_keys: set[object] = set()
    for stmt in statements[first_index + 1 : last_index]:
        assignment = _assignment_statement_8616(stmt)
        if assignment is None:
            _seg_global_debug_log_8616("[seg-global-dword-update] gap non-assignment stmt=%s", _debug_c_repr_8616(stmt))
            return False
        lhs = assignment.lhs
        if _direct_global_lvalue_identity_8616(lhs) is not None:
            continue
        rhs = assignment.rhs
        if _same_c_expression_8616(lhs, rhs) or _same_segment_pointer_helper_self_assignment_8616(lhs, rhs):
            continue
        keys = _copy_keys_8616(lhs)
        if not keys or _rhs_has_obvious_side_effect_8616(rhs):
            _seg_global_debug_log_8616(
                "[seg-global-dword-update] gap non-removable keys=%r side_effect=%s stmt=%s",
                keys,
                _rhs_has_obvious_side_effect_8616(rhs),
                _debug_c_repr_8616(stmt),
            )
            return False
        assigned_keys.update(keys)
    for key in assigned_keys:
        if _copy_key_used_outside_ids_in_statement_list_8616(statements, consumed_ids, key):
            _seg_global_debug_log_8616("[seg-global-dword-update] gap live key=%r", key)
            return False
    return True


def _same_segment_pointer_helper_self_assignment_8616(lhs: object, rhs: object) -> cython.bint:
    if not isinstance(lhs, CFunctionCall) or not isinstance(rhs, CFunctionCall):
        return False
    helper_names = {helper.helper_name for helper in iter(SegmentPointerHelper8616)}
    lhs_name = (_cfunction_call_name_8616(lhs) or "").upper()
    rhs_name = (_cfunction_call_name_8616(rhs) or "").upper()
    if lhs_name != rhs_name or lhs_name not in helper_names:
        return False
    lhs_args = tuple(lhs.args or ())
    rhs_args = tuple(rhs.args or ())
    if operator.ne(len(lhs_args), len(rhs_args)):
        return False
    return all(
        _same_segment_pointer_helper_arg_8616(lhs_arg, rhs_arg)
        for lhs_arg, rhs_arg in builtins.iter(zip(lhs_args, rhs_args, strict=True))
    )


@cython.ccall
def _same_segment_pointer_helper_arg_8616(lhs: object, rhs: object) -> cython.bint:
    if _same_c_expression_8616(lhs, rhs):
        return True
    lhs_keys = _copy_keys_8616(lhs)
    rhs_keys = _copy_keys_8616(rhs)
    return bool(lhs_keys) and lhs_keys == rhs_keys


def _remove_segment_pointer_helper_self_assignments_8616(
    root: CStatements,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    changed = False

    def process_statements(node: object) -> None:
        """Walk a dynamic boundary: angr codegen statement-node attributes."""
        assignment: object
        statements: object

        nonlocal changed
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            index = 0
            while index < len(statements):
                assignment = _assignment_statement_8616(statements[index])
                if assignment is not None and _same_segment_pointer_helper_self_assignment_8616(
                    assignment.lhs,
                    assignment.rhs,
                ):
                    del statements[index]
                    stats.direct_symbol_segment_pointer_self_assignment_removed_count += 1
                    stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
                    changed = True
                    continue
                process_statements(statements[index])
                index += 1
        _walk_statement_container_children_8616(node, process_statements)

    process_statements(root)
    return changed


def _materialize_direct_global_word_store_pairs_8616(
    root: CStatements,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    changed = False

    def process_statements(node: object) -> None:
        """Walk a dynamic boundary: angr codegen statement-node attributes."""
        replacement: object
        statements: object

        nonlocal changed
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            copies: dict[CopyKey8616, object] = {}
            index = 0
            while index + 1 < len(statements):
                replacement = _match_direct_global_word_store_pair_8616(
                    statements[index],
                    statements[index + 1],
                    codegen,
                    direct_by_offset,
                    direct_update_by_offset,
                    stats,
                    copies,
                )
                if replacement is None:
                    process_statements(statements[index])
                    _record_assignment_copy_8616(statements[index], copies)
                    index += 1
                    continue
                statements[index] = replacement
                del statements[index + 1]
                changed = True
                continue
            if index < len(statements):
                process_statements(statements[index])
                _record_assignment_copy_8616(statements[index], copies)
        _walk_statement_container_children_8616(node, process_statements)

    process_statements(root)
    return changed


def _materialize_direct_global_dword_store_pairs_8616(
    root: CStatements,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_call_return_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    changed = False

    def process_statements(node: object) -> None:
        """Walk a dynamic boundary: angr codegen statement-node attributes."""
        match: object
        statements: object

        nonlocal changed
        statements = getattr(node, "statements", None)
        if isinstance(statements, list):
            index = 0
            while index + 1 < len(statements):
                match = _match_direct_global_dword_store_pair_8616(
                    statements[index - 1] if index > 0 else None,
                    statements[index],
                    statements[index + 1],
                    codegen,
                    direct_by_offset,
                    direct_call_return_by_offset,
                    stats,
                )
                if match is None:
                    process_statements(statements[index])
                    index += 1
                    continue
                replacement, consume_previous = match
                if consume_previous and index > 0:
                    statements[index - 1] = replacement
                    del statements[index + 1]
                    del statements[index]
                    index = max(index - 1, 0)
                    changed = True
                    continue
                statements[index] = replacement
                del statements[index + 1]
                changed = True
                continue
            if index < len(statements):
                process_statements(statements[index])
        _walk_statement_container_children_8616(node, process_statements)

    process_statements(root)
    return changed


@cython.ccall
def _dword_store_pair_rhs_8616(
    codegen: CodegenBoundary8616,
    previous_stmt: object,
    low_assignment: CAssignment,
    high_assignment: CAssignment,
    call_return_evidence: object,
    stats: SegmentedGlobalLoadStats8616,
) -> tuple[object | None, cython.bint]:
    """Resolve the dword rhs, preferring a proven call-return carrier."""
    rhs: object
    consume_previous = False
    rhs = _make_wide_call_return_dword_store_rhs_8616(
        codegen,
        previous_stmt,
        low_assignment.rhs,
        high_assignment.rhs,
    )
    if rhs is not None:
        consume_previous = True
    else:
        rhs = _reuse_direct_global_call_return_store_rhs_8616(
            codegen,
            previous_stmt,
            call_return_evidence,
            low_assignment.rhs,
            high_assignment.rhs,
        )
        consume_previous = rhs is not None
    if rhs is not None and call_return_evidence is not None:
        stats.direct_symbol_call_return_materialized_count += 1
    if rhs is None:
        rhs = _make_direct_global_dword_store_rhs_8616(
            codegen,
            low_assignment.rhs,
            high_assignment.rhs,
        )
    return rhs, consume_previous


@cython.ccall
def _match_direct_global_dword_store_pair_8616(
    previous_stmt: object,
    low_stmt: object,
    high_stmt: object,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_call_return_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> DwordStorePairMatch8616:
    call_return_evidence: object
    dword_ref: object
    high_assignment: object
    high_identity: object
    high_ref: object
    lhs: object
    low_assignment: object
    low_identity: object
    low_ref: object
    rhs: object
    low_assignment = _assignment_statement_8616(low_stmt)
    high_assignment = _assignment_statement_8616(high_stmt)
    if low_assignment is None or high_assignment is None:
        return None
    low_lhs = low_assignment.lhs
    high_lhs = high_assignment.lhs
    low_identity = _direct_global_lvalue_identity_8616(low_lhs)
    high_identity = _direct_global_lvalue_identity_8616(high_lhs)
    if low_identity is None or high_identity is None:
        return None
    low_addr, low_width = low_identity
    high_addr, high_width = high_identity
    if low_width != 2 or high_width != 2 or operator.ne(((low_addr + 2) & 0xFFFF), (high_addr & 0xFFFF)):
        return None
    low_ref = direct_by_offset.get((low_addr & 0xFFFF, 2))
    high_ref = direct_by_offset.get((high_addr & 0xFFFF, 2))
    dword_ref = direct_by_offset.get((low_addr & 0xFFFF, 4))
    if low_ref is None or high_ref is None or dword_ref is None:
        return None
    if operator.ne(_sanitize_identifier_8616(low_ref.name), _sanitize_identifier_8616(high_ref.name)):
        return None
    if operator.ne(_sanitize_identifier_8616(low_ref.name), _sanitize_identifier_8616(dword_ref.name)):
        return None
    if int(low_ref.relative_disp) != 0 or int(high_ref.relative_disp) != 2:
        return None
    lhs = _make_direct_global_symbol_expr_8616(codegen, dword_ref, 4)
    call_return_evidence = _direct_global_call_return_store_evidence_for_pair_8616(
        direct_call_return_by_offset.get((low_addr & 0xFFFF, 4), ()),
        low_assignment,
        high_assignment,
    )
    rhs, consume_previous = _dword_store_pair_rhs_8616(
        codegen,
        previous_stmt,
        low_assignment,
        high_assignment,
        call_return_evidence,
        stats,
    )
    if lhs is None or rhs is None:
        return None
    stats.direct_symbol_materialized_count += 1
    stats.direct_symbol_store_materialized_count += 1
    stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
    tags = (
        _direct_call_return_store_tags_8616(
            call_return_evidence,
            low_assignment,
            high_assignment,
        )
        if call_return_evidence is not None
        else low_assignment.tags
    )
    return CAssignment(lhs, rhs, codegen=codegen, tags=tags), consume_previous


@cython.ccall
def _make_wide_call_return_dword_store_rhs_8616(
    codegen: CodegenBoundary8616,
    previous_stmt: object,
    low_rhs: object,
    high_rhs: object,
) -> CExpression | None:
    previous_assignment: object
    previous_assignment = _assignment_statement_8616(previous_stmt)
    if previous_assignment is None:
        return None
    previous_lhs = previous_assignment.lhs
    previous_rhs = previous_assignment.rhs
    if not isinstance(previous_rhs, CFunctionCall):
        return None
    if _cvariable_key_8616(previous_lhs) is None or operator.ne(_cvariable_key_8616(previous_lhs), _cvariable_key_8616(low_rhs)):
        return None
    high_reg_name = _register_name_for_dword_high_half_8616(codegen, high_rhs)
    if high_reg_name not in {"dx", "edx"}:
        return None
    return previous_rhs


@cython.ccall
def _direct_global_call_return_store_evidence_for_pair_8616(
    candidates: object,
    low_assignment: object,
    high_assignment: object,
) -> DirectGlobalCallReturnStoreEvidence8616 | None:
    high_ins_addr: object
    low_ins_addr: object
    candidate: object
    if not candidates:
        return None
    low_ins_addr = _statement_ins_addr_8616(low_assignment)
    high_ins_addr = _statement_ins_addr_8616(high_assignment)
    if low_ins_addr is None and high_ins_addr is None:
        return candidates[0] if len(candidates) == 1 else None
    for candidate in candidates:
        if candidate.width != 4 or candidate.high_store_ins_addr is None:
            continue
        if low_ins_addr is not None and operator.ne(low_ins_addr, candidate.low_store_ins_addr):
            continue
        if high_ins_addr is not None and operator.ne(high_ins_addr, candidate.high_store_ins_addr):
            continue
        return candidate
    return None


@cython.ccall
def _statement_ins_addr_8616(stmt: object) -> int | None:
    """Return a C AST statement instruction address from dynamic angr codegen tags.

    Dynamic boundary: angr codegen statement nodes expose ``tags`` at runtime.
    """

    try:
        tags = typing.cast(_TaggedCNodeBoundary8616, stmt).tags
        get_tag = tags.get
    except AttributeError:
        return None
    ins_addr = get_tag("ins_addr")
    return int(ins_addr) if isinstance(ins_addr, int) else None


@cython.ccall
def _cfunction_call_name_8616(node: object) -> object:
    """Return a call name from dynamic angr codegen call metadata.

    Dynamic boundary: angr codegen call nodes expose callee metadata by runtime surface.
    """
    raw_name: object

    if not isinstance(node, CFunctionCall):
        return None
    raw_name = node.callee_target
    if not isinstance(raw_name, str):
        raw_name = getattr(node.callee_func, "name", None)
    if not isinstance(raw_name, str):
        return None
    name = raw_name.strip().lstrip("_")
    return name or None


@cython.ccall
def _direct_global_call_return_standalone_call_8616(
    stmt: object,
    evidence: object,
) -> CFunctionCall | None:
    """Return an exact standalone call proven by typed call/store evidence."""
    call: object

    if evidence is None:
        return None
    call = _standalone_cfunction_call_8616(stmt)
    if call is None or not _call_matches_direct_global_return_evidence_8616(call, evidence):
        return None
    if operator.ne(_consistent_statement_ins_addr_8616(stmt, call), evidence.source_call_ins_addr):
        return None
    return call


def _filter_call_return_carrier_statements_8616(
    statements: object,
    root: CStatements,
    codegen: CodegenBoundary8616,
    active_evidence: object,
    stats: SegmentedGlobalLoadStats8616,
    process_statement: Callable[[object], None],
) -> cython.bint:
    """Drop call/store carriers already consumed by call-return materialization."""
    carrier_key: object
    consumed_store: object
    stmt: object
    kept = []
    changed = False
    for stmt in statements:
        if any(
            _direct_global_call_return_standalone_call_8616(stmt, evidence) is not None
            for evidence in iter(active_evidence)
        ):
            stats.direct_symbol_call_return_carrier_removed_count += 1
            changed = True
            continue
        carrier_key = _direct_global_call_return_carrier_key_8616(root, stmt, active_evidence)
        if carrier_key is not None:
            changed = True
            continue
        if _direct_global_call_return_stale_recombine_8616(codegen, stmt, active_evidence):
            changed = True
            continue
        consumed_store = _direct_global_call_return_consumed_store_8616(codegen, stmt, active_evidence)
        if consumed_store is not None:
            stats.direct_symbol_call_return_carrier_removed_count += 1
            if consumed_store.width in {1, 2}:
                stats.direct_symbol_call_return_materialized_count += 1
            changed = True
            continue
        process_statement(stmt)
        kept.append(stmt)
    if changed:
        statements[:] = kept
    return changed


def _remove_materialized_direct_global_call_return_carriers_8616(
    root: CStatements,
    codegen: CodegenBoundary8616,
    evidence_items: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Remove exact call/store carriers consumed by call-return materialization."""

    active_evidence = _materialized_direct_global_call_return_evidence_8616(root, evidence_items)
    if not active_evidence:
        return False
    changed = False

    def process_statements(node: object) -> None:
        """Walk a dynamic boundary: angr codegen statement-node attributes."""
        statements: object

        nonlocal changed
        statements = getattr(node, "statements", None)
        if isinstance(statements, list) and _filter_call_return_carrier_statements_8616(
            statements, root, codegen, active_evidence, stats, process_statements
        ):
            changed = True
        _walk_statement_container_children_8616(node, process_statements)

    process_statements(root)
    return changed


@cython.ccall
def _direct_global_call_return_consumed_store_8616(
    codegen: CodegenBoundary8616,
    stmt: object,
    evidence_items: object,
) -> DirectGlobalCallReturnStoreEvidence8616 | None:
    """Match an exact pure AX/DX store already represented by a canonical call assignment."""
    assignment: object
    ins_addr: object
    lhs_identity: object
    project: object
    evidence: object

    assignment = _assignment_statement_8616(stmt)
    if assignment is None or not isinstance(assignment.rhs, CVariable):
        return None
    ins_addr = _statement_ins_addr_8616(stmt)
    lhs_identity = _direct_global_lvalue_identity_8616(assignment.lhs)
    project = _codegen_project_optional_8616(codegen)
    if ins_addr is None or lhs_identity is None or project is None:
        return None
    register_name = _cvariable_register_name_8616(project, assignment.rhs)
    for evidence in evidence_items:
        offset = evidence.offset & 0xFFFF
        if (
            evidence.width == 1
            and operator.eq(ins_addr, evidence.low_store_ins_addr)
            and operator.eq(lhs_identity, (offset, 1))
            and register_name == "al"
        ):
            return evidence
        if (
            evidence.width == 2
            and operator.eq(ins_addr, evidence.low_store_ins_addr)
            and operator.eq(lhs_identity, (offset, 2))
            and register_name in {"ax", "eax"}
        ):
            return evidence
        if evidence.width != 4:
            continue
        if (
            operator.eq(ins_addr, evidence.low_store_ins_addr)
            and operator.eq(lhs_identity, (offset, 2))
            and register_name in {"ax", "eax"}
        ):
            return evidence
        if (
            evidence.high_store_ins_addr is not None
            and operator.eq(ins_addr, evidence.high_store_ins_addr)
            and operator.eq(lhs_identity, ((offset + 2) & 0xFFFF, 2))
            and register_name in {"dx", "edx"}
        ):
            return evidence
    return None


def _direct_global_call_return_stale_recombine_8616(
    codegen: CodegenBoundary8616,
    stmt: object,
    evidence_items: object,
) -> cython.bint:
    assignment: object
    lhs_identity: object
    assignment = _assignment_statement_8616(stmt)
    if assignment is None:
        return False
    lhs_identity = _direct_global_lvalue_identity_8616(assignment.lhs)
    if lhs_identity is None:
        return False
    if not any((item.offset & 0xFFFF, item.width) == (lhs_identity[0] & 0xFFFF, lhs_identity[1]) for item in iter(evidence_items)):
        return False
    return _rhs_is_dx_ax_return_recombine_8616(codegen, assignment.rhs)


@cython.ccall
def _rhs_is_dx_ax_return_recombine_8616(codegen: CodegenBoundary8616, rhs: object) -> cython.bint:
    if not isinstance(rhs, CBinaryOp) or rhs.op != "Or":
        return False
    lhs = rhs.lhs
    rhs_node = rhs.rhs
    if _register_name_for_dword_low_half_8616(codegen, lhs) in {"ax", "eax"} and _rhs_is_dx_shift_16_8616(
        codegen,
        rhs_node,
    ):
        return True
    return bool(_register_name_for_dword_low_half_8616(codegen, rhs_node) in {"ax", "eax"} and _rhs_is_dx_shift_16_8616(codegen, lhs))


@cython.ccall
def _rhs_is_dx_shift_16_8616(codegen: CodegenBoundary8616, node: object) -> cython.bint:
    if not isinstance(node, CBinaryOp) or node.op not in {"Shl", "LShift"}:
        return False
    if _constant_int_8616(node.rhs) != 16:
        return False
    return _register_name_for_dword_high_half_8616(codegen, node.lhs) in {"dx", "edx"}


@cython.ccall
def _materialized_direct_global_call_return_evidence_8616(
    root: CStatements,
    evidence_items: object,
) -> tuple[DirectGlobalCallReturnStoreEvidence8616, ...]:
    assignment: object
    item: object
    lhs_identity: object
    rhs_name: object
    node: object
    if not evidence_items:
        return ()
    by_key = {(item.offset & 0xFFFF, item.width, item.source_call_name): item for item in iter(evidence_items)}
    active: list[DirectGlobalCallReturnStoreEvidence8616] = []
    for node in _iter_c_nodes_deep_8616(root):
        assignment = _assignment_statement_8616(node)
        if assignment is None:
            continue
        lhs_identity = _direct_global_lvalue_identity_8616(assignment.lhs)
        if lhs_identity is None:
            continue
        rhs_name = _cfunction_call_name_8616(assignment.rhs)
        if rhs_name is None:
            continue
        item = by_key.get((lhs_identity[0] & 0xFFFF, lhs_identity[1], rhs_name))
        if item is not None:
            active.append(item)
    return tuple(active)


def _direct_global_call_return_carrier_key_8616(
    root: CStatements,
    stmt: object,
    evidence_items: object,
) -> object:
    assignment: object
    ins_addr: object
    lhs_identity: object
    lhs_key: object
    rhs_name: object
    assignment = _assignment_statement_8616(stmt)
    if assignment is None:
        return None
    rhs_name = _cfunction_call_name_8616(assignment.rhs)
    if rhs_name is None:
        return None
    ins_addr = _statement_ins_addr_8616(stmt)
    matching_evidence = tuple(
        item
        for item in iter(evidence_items)
        if operator.eq(item.source_call_name, rhs_name)
        and (ins_addr is None or operator.eq(item.source_call_ins_addr, ins_addr))
    )
    if not matching_evidence:
        return None
    lhs_identity = _direct_global_lvalue_identity_8616(assignment.lhs)
    if lhs_identity is not None and any(
        operator.eq((item.offset & 0xFFFF, item.width), lhs_identity) for item in iter(matching_evidence)
    ):
        return None
    lhs_key = _cvariable_key_8616(assignment.lhs)
    if lhs_key is None or _cvariable_key_used_outside_statement_8616(root, stmt, lhs_key):
        return None
    return lhs_key


def _cvariable_key_used_outside_statement_8616(root: CStatements, skip_stmt: object, key: object) -> cython.bint:
    skip_ids = {id(skip_stmt)}
    skip_ids.update(id(child) for child in builtins.iter(_iter_c_nodes_deep_8616(skip_stmt)))
    return _cvariable_key_used_outside_ids_8616(root, skip_ids, key)


@cython.ccall
def _cvariable_key_used_outside_ids_8616(root: CStatements, skip_ids: object, key: object) -> cython.bint:
    node: object
    for node in _iter_c_nodes_deep_8616(root):
        if id(node) in skip_ids:
            continue
        if operator.eq(_cvariable_key_8616(node), key):
            return True
    return False


@cython.ccall
def _copy_key_used_outside_ids_8616(root: CStatements, skip_ids: object, key: object) -> cython.bint:
    node: object
    debug_enabled = bool(os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"))
    for node in _iter_c_nodes_deep_8616(root):
        if id(node) in skip_ids:
            continue
        if key in _copy_keys_8616(node):
            if debug_enabled:
                log.warning("[seg-global-dword-update] outside live key=%r node=%s", key, _debug_c_repr_8616(node))
            return True
    return False


@cython.ccall
def _copy_key_used_outside_ids_in_statement_list_8616(
    statements: object,
    skip_ids: object,
    key: object,
) -> cython.bint:
    node: object
    stmt: object
    debug_enabled = bool(os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"))
    for stmt in statements:
        for node in _iter_c_nodes_deep_8616(stmt):
            if id(node) in skip_ids:
                continue
            if key in _copy_keys_8616(node):
                if debug_enabled:
                    log.warning(
                        "[seg-global-dword-update] outside live key=%r node=%s",
                        key,
                        _debug_c_repr_8616(node),
                    )
                return True
    return False


@cython.ccall
def _reuse_direct_global_call_return_store_rhs_8616(
    codegen: CodegenBoundary8616,
    previous_stmt: object,
    evidence: object,
    low_rhs: object,
    high_rhs: object,
) -> CFunctionCall | None:
    """Reuse an exact adjacent call; carrier reads cannot introduce a call.

    Instruction-store candidates do not prove that a call executes on every
    path. Keep the original call node, arguments and evaluation count, or
    retain the register-valued store when its placement is unavailable.
    """
    if evidence is None:
        return None
    if _register_name_for_dword_low_half_8616(codegen, low_rhs) not in {"ax", "eax"}:
        return None
    if _register_name_for_dword_high_half_8616(codegen, high_rhs) not in {"dx", "edx"}:
        return None
    return _direct_global_call_return_standalone_call_8616(previous_stmt, evidence)


@cython.ccall
def _register_name_for_dword_low_half_8616(codegen: CodegenBoundary8616, expr: object) -> object:
    return _register_name_for_dword_half_8616(codegen, expr)


@cython.ccall
def _register_name_for_dword_high_half_8616(codegen: CodegenBoundary8616, expr: object) -> object:
    return _register_name_for_dword_half_8616(codegen, expr)


@cython.ccall
def _register_name_for_dword_half_8616(codegen: CodegenBoundary8616, expr: object) -> object:
    project: object
    if not isinstance(expr, CVariable):
        return None
    project = _codegen_project_optional_8616(codegen)
    if project is not None:
        reg_name = _cvariable_register_name_8616(project, expr)
        if isinstance(reg_name, str) and reg_name:
            return reg_name.lower()
    variable = expr.variable
    raw_name = expr.name or variable.name
    if isinstance(raw_name, str) and raw_name:
        return raw_name.lower()
    if isinstance(variable, SimRegisterVariable):
        reg = variable.reg
        return f"reg:{reg}" if isinstance(reg, int) else None
    return None


@cython.ccall
def _make_direct_global_dword_store_rhs_8616(
    codegen: CodegenBoundary8616,
    low_rhs: object,
    high_rhs: object,
) -> object | None:
    high_constant: object
    low_constant: object
    low_constant = _constant_int_8616(low_rhs)
    high_constant = _constant_int_8616(high_rhs)
    if low_constant is not None and high_constant is not None:
        value = (int(low_constant) & 0xFFFF) | ((int(high_constant) & 0xFFFF) << 16)
        return cast(object, CConstant(value, SimTypeLong(False), codegen=codegen))
    if high_constant == 0:
        return low_rhs
    high_shifted = CBinaryOp(
        "Shl",
        high_rhs,
        CConstant(16, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )
    return cast(object, CBinaryOp("Or", low_rhs, high_shifted, codegen=codegen))


@cython.ccall
def _emit_word_pair_normalized_8616(
    codegen: CodegenBoundary8616,
    ref: DirectGlobalSymbolRef8616,
    low_assignment: CAssignment,
    high_assignment: CAssignment,
    direct_update_by_offset: object,
    low_addr: cython.longlong,
    copies: object,
    stats: SegmentedGlobalLoadStats8616,
) -> CAssignment | None:
    """Emit a word store when the byte pair normalizes to an update rhs."""
    lhs: object
    normalized_rhs: object
    normalized_rhs = _direct_global_word_update_rhs_from_byte_pair_8616(
        codegen,
        ref,
        low_assignment.rhs,
        high_assignment.rhs,
        direct_update_by_offset.get((low_addr & 0xFFFF, 2), []),
        copies,
    )
    if normalized_rhs is None:
        return None
    lhs = _make_direct_global_symbol_expr_8616(codegen, ref, 2)
    if lhs is None:
        return None
    stats.direct_symbol_materialized_count += 1
    stats.direct_symbol_store_materialized_count += 1
    if (low_addr & 0xFFFF, 2) in direct_update_by_offset:
        stats.direct_symbol_update_materialized_count += 1
    stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
    return CAssignment(lhs, normalized_rhs, codegen=codegen, tags=low_assignment.tags)


@cython.ccall
def _emit_word_pair_safe_source_8616(
    codegen: CodegenBoundary8616,
    ref: DirectGlobalSymbolRef8616,
    low_assignment: CAssignment,
    high_assignment: CAssignment,
    copies: object,
    stats: SegmentedGlobalLoadStats8616,
) -> CAssignment | None:
    """Emit a word store from two provably safe byte sources."""
    lhs: object
    rhs: object
    low_source = _resolve_copy_8616(low_assignment.rhs, copies)
    high_source = _resolve_copy_8616(high_assignment.rhs, copies)
    if not (_word_store_source_is_safe_8616(low_source) and _word_store_source_is_safe_8616(high_source)):
        return None
    lhs = _make_direct_global_symbol_expr_8616(codegen, ref, 2)
    rhs = _make_direct_global_word_store_rhs_from_byte_exprs_8616(codegen, low_source, high_source)
    if lhs is None or rhs is None:
        return None
    stats.direct_symbol_materialized_count += 1
    stats.direct_symbol_store_materialized_count += 1
    stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
    return CAssignment(lhs, rhs, codegen=codegen, tags=low_assignment.tags)


@cython.ccall
def _emit_word_pair_constant_8616(
    codegen: CodegenBoundary8616,
    ref: DirectGlobalSymbolRef8616,
    low_assignment: CAssignment,
    high_assignment: CAssignment,
    low_stmt: object,
    high_stmt: object,
    copies: object,
    stats: SegmentedGlobalLoadStats8616,
) -> CAssignment | None:
    """Emit a word store from two constant byte sources."""
    high_value: object
    lhs: object
    low_value: object
    low_value = _constant_int_8616(_resolve_copy_8616(low_assignment.rhs, copies))
    high_value = _constant_int_8616(_resolve_copy_8616(high_assignment.rhs, copies))
    if low_value is None or high_value is None:
        _debug_direct_store_refusal_8616(
            "rhs_shape",
            low_stmt,
            high_stmt,
            low_rhs=_debug_source_8616(low_assignment.rhs),
            high_rhs=_debug_source_8616(high_assignment.rhs),
            resolved_low=_debug_source_8616(_resolve_copy_8616(low_assignment.rhs, copies)),
            resolved_high=_debug_source_8616(_resolve_copy_8616(high_assignment.rhs, copies)),
        )
        return None
    value = (int(low_value) & 0xFF) | ((int(high_value) & 0xFF) << 8)
    lhs = _make_direct_global_symbol_expr_8616(codegen, ref, 2)
    if lhs is None:
        return None
    rhs = CConstant(value, SimTypeShort(False), codegen=codegen)
    stats.direct_symbol_materialized_count += 1
    stats.direct_symbol_store_materialized_count += 1
    stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
    return CAssignment(lhs, rhs, codegen=codegen, tags=low_assignment.tags)


def _match_direct_global_word_store_pair_8616(
    low_stmt: object,
    high_stmt: object,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    direct_update_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
    copies: object = None,
) -> CAssignment | None:
    assignment: object
    high_assignment: object
    high_identity: object
    low_assignment: object
    low_identity: object
    ref: object
    emit: object
    if copies is None:
        copies = {}
    low_assignment = _assignment_statement_8616(low_stmt)
    high_assignment = _assignment_statement_8616(high_stmt)
    if low_assignment is None or high_assignment is None:
        _debug_direct_store_refusal_8616("not_assignment_pair", low_stmt, high_stmt)
        return None
    low_lhs = low_assignment.lhs
    high_lhs = high_assignment.lhs
    low_identity = _direct_global_lvalue_identity_8616(low_lhs)
    high_identity = _direct_global_lvalue_identity_8616(high_lhs)
    if low_identity is None or high_identity is None:
        _debug_direct_store_refusal_8616(
            "lvalue_shape",
            low_stmt,
            high_stmt,
            low_lvalue=_debug_lvalue_8616(low_lhs),
            high_lvalue=_debug_lvalue_8616(high_lhs),
        )
        return None
    low_addr, low_width = low_identity
    high_addr, high_width = high_identity
    if low_width != 1 or high_width != 1 or operator.ne(((low_addr + 1) & 0xFFFF), (high_addr & 0xFFFF)):
        _debug_direct_store_refusal_8616(
            "byte_sequence",
            low_stmt,
            high_stmt,
            low_addr=f"{low_addr:#x}",
            low_width=low_width,
            high_addr=f"{high_addr:#x}",
            high_width=high_width,
        )
        return None
    ref = direct_by_offset.get((low_addr & 0xFFFF, 2))
    if ref is None:
        _debug_direct_store_refusal_8616(
            "no_direct_ref",
            low_stmt,
            high_stmt,
            low_addr=f"{low_addr:#x}",
            evidence_keys=tuple(sorted(direct_by_offset)),
        )
        return None
    emitters: tuple[Callable[[], CAssignment | None], ...] = (
        lambda: _emit_word_pair_normalized_8616(
            codegen, ref, low_assignment, high_assignment,
            direct_update_by_offset, low_addr, copies, stats,
        ),
        lambda: _emit_word_pair_safe_source_8616(
            codegen, ref, low_assignment, high_assignment, copies, stats,
        ),
        lambda: _emit_word_pair_constant_8616(
            codegen, ref, low_assignment, high_assignment,
            low_stmt, high_stmt, copies, stats,
        ),
    )
    for emit in emitters:
        assignment = emit()
        if assignment is not None:
            return assignment
    return None


@cython.ccall
def _make_direct_global_word_store_rhs_from_byte_exprs_8616(
    codegen: CodegenBoundary8616,
    low_rhs: object,
    high_rhs: object,
) -> object:
    high_const: object
    low_const: object
    low_const = _constant_int_8616(low_rhs)
    high_const = _constant_int_8616(high_rhs)
    if low_const is not None and high_const is not None:
        return CConstant(((int(high_const) & 0xFF) << 8) | (int(low_const) & 0xFF), SimTypeShort(False), codegen=codegen)
    low_expr = CBinaryOp(
        "And",
        low_rhs,
        CConstant(0xFF, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )
    high_expr = CBinaryOp(
        "Shl",
        CBinaryOp(
            "And",
            high_rhs,
            CConstant(0xFF, SimTypeShort(False), codegen=codegen),
            codegen=codegen,
        ),
        CConstant(8, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )
    return CBinaryOp("Or", low_expr, high_expr, codegen=codegen)


@cython.ccall
def _make_direct_global_store_assignment_exprs_8616(
    codegen: CodegenBoundary8616,
    ref: DirectGlobalSymbolRef8616,
    width: cython.longlong,
    rhs: object,
    direct_by_offset: object,
) -> tuple[object | None, object | None]:
    merged_rhs: object
    scalar: object
    scalar_ref: object
    scalar_ref = _dword_scalar_ref_for_subword_ref_8616(ref, direct_by_offset)
    if scalar_ref is None:
        return _make_direct_global_symbol_expr_8616(codegen, ref, width), rhs
    scalar = _make_direct_global_symbol_expr_8616(codegen, scalar_ref, 4)
    if scalar is None:
        return None, None
    rhs = _project_direct_global_subword_refs_in_expr_8616(codegen, ref, rhs, direct_by_offset)
    merged_rhs = _make_dword_scalar_subword_store_rhs_8616(codegen, scalar, int(ref.relative_disp), rhs)
    if merged_rhs is None:
        return None, None
    return scalar, merged_rhs


def _project_direct_global_subword_refs_in_expr_8616(
    codegen: CodegenBoundary8616,
    ref: DirectGlobalSymbolRef8616,
    expr: object,
    direct_by_offset: object,
) -> object:
    direct_expr: object
    projected_expr: object
    direct_expr = _make_direct_global_symbol_expr_8616(codegen, ref, int(ref.width or 2))
    projected_expr = _make_direct_global_symbol_or_projection_expr_8616(
        codegen,
        ref,
        int(ref.width or 2),
        direct_by_offset,
    )
    if direct_expr is None or projected_expr is None:
        return expr
    if _same_c_expression_8616(expr, direct_expr):
        return projected_expr

    def transform(node: object) -> object:
        if _same_c_expression_8616(node, direct_expr):
            return projected_expr
        return node

    if _replace_c_children_8616(expr, transform):
        return expr
    return expr


@cython.ccall
def _make_dword_scalar_subword_store_rhs_8616(
    codegen: CodegenBoundary8616,
    scalar: object,
    relative_disp: cython.longlong,
    word_rhs: object,
) -> object | None:
    if not isinstance(word_rhs, CExpression) or _rhs_has_obvious_side_effect_8616(word_rhs):
        return None
    wide_word_rhs = CTypeCast(None, SimTypeLong(False), word_rhs, codegen=codegen)
    word_value = CBinaryOp(
        "And",
        wide_word_rhs,
        CConstant(0xFFFF, SimTypeLong(False), codegen=codegen),
        codegen=codegen,
    )
    if int(relative_disp) == 0:
        preserved = CBinaryOp(
            "And",
            scalar,
            CConstant(0xFFFF0000, SimTypeLong(False), codegen=codegen),
            codegen=codegen,
        )
        return cast(object, CBinaryOp("Or", preserved, word_value, codegen=codegen))
    if int(relative_disp) == 2:
        preserved = CBinaryOp(
            "And",
            scalar,
            CConstant(0xFFFF, SimTypeLong(False), codegen=codegen),
            codegen=codegen,
        )
        shifted = CBinaryOp(
            "Shl",
            word_value,
            CConstant(16, SimTypeShort(False), codegen=codegen),
            codegen=codegen,
        )
        return cast(object, CBinaryOp("Or", preserved, shifted, codegen=codegen))
    return None


@cython.ccall
def _direct_global_word_update_rhs_from_byte_pair_8616(
    codegen: CodegenBoundary8616,
    ref: DirectGlobalSymbolRef8616,
    low_rhs: object,
    high_rhs: object,
    update_evidence: object,
    copies: object = None,
) -> object | None:
    matched_update: object
    normalized: object
    word_constant: object
    word_source: object
    word_source = _word_source_for_byte_pair_store_8616(high_rhs, low_rhs, copies or {})
    if word_source is None:
        return None
    word_constant = _constant_int_8616(word_source)
    if word_constant is not None:
        return cast(
            object,
            CConstant(int(word_constant) & 0xFFFF, SimTypeShort(False), codegen=codegen),
        )
    normalized = _normalize_direct_global_word_update_rhs_8616(codegen, ref, word_source)
    if normalized is not None:
        return normalized
    source_delta = _direct_global_word_update_expr_delta_8616(word_source)
    matched_update = _direct_global_update_evidence_for_delta_8616(update_evidence, source_delta)
    if matched_update is not None:
        return _direct_global_delta_rhs_8616(codegen, ref, matched_update.delta)
    if _word_store_source_is_safe_8616(word_source):
        return word_source
    return None


@cython.ccall
def _direct_global_word_update_expr_delta_8616(expr: object) -> int | None:
    rhs_const: object
    if not isinstance(expr, CBinaryOp) or expr.op not in {"Add", "Sub"}:
        return None
    rhs_const = _constant_int_8616(expr.rhs)
    if rhs_const is None:
        return None
    delta = int(rhs_const)
    return delta if expr.op == "Add" else -delta


@cython.ccall
def _direct_global_update_evidence_for_delta_8616(
    candidates: object,
    delta: object,
) -> DirectGlobalUpdateEvidence8616 | None:
    candidate: object
    if delta is None:
        return None
    for candidate in candidates:
        if operator.eq(int(candidate.delta), int(delta)):
            return candidate
    return None


@cython.ccall
def _direct_global_store_lvalue_ref_8616(
    direct_by_offset: object,
    addr: cython.longlong,
    width: cython.longlong,
) -> DirectGlobalSymbolRef8616 | None:
    ref: object
    word_ref: object
    ref = direct_by_offset.get((addr & 0xFFFF, width))
    if ref is not None:
        return ref
    if width != 1:
        return None
    word_ref = direct_by_offset.get((addr & 0xFFFF, 2))
    if word_ref is None or int(word_ref.relative_disp) != 0:
        return None
    return word_ref


@cython.ccall
def _materialize_direct_global_single_byte_stores_8616(
    root: CStatements,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> cython.bint:
    assignment: object
    lhs_identity: object
    ref: object
    rhs: object
    stmt: object
    changed = False
    if query_index is not None:
        query_index.require_root(root)
    nodes = query_index.nodes if query_index is not None else _iter_c_nodes_deep_8616(root)
    for stmt in nodes:
        assignment = _assignment_statement_8616(stmt)
        if assignment is None:
            continue
        lhs_identity = _direct_global_lvalue_identity_8616(assignment.lhs)
        if lhs_identity is None:
            continue
        addr, width = lhs_identity
        if width != 1:
            continue
        ref = _direct_global_ref_covering_byte_8616(direct_by_offset, addr)
        if ref is None or int(ref.width or 0) != 2:
            continue
        byte_delta = (int(addr) - int(ref.offset)) & 0xFFFF
        if byte_delta not in {0, 1}:
            continue
        base_expr = _make_direct_global_symbol_expr_8616(codegen, ref, 2)
        if not isinstance(base_expr, CExpression):
            continue
        rhs = _make_direct_global_single_byte_store_rhs_8616(
            codegen,
            base_expr,
            assignment.rhs,
            byte_delta,
        )
        if rhs is None:
            continue
        assignment.lhs = _make_direct_global_symbol_expr_8616(codegen, ref, 2)
        assignment.rhs = rhs
        stats.direct_symbol_materialized_count += 1
        stats.direct_symbol_store_materialized_count += 1
        stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
        changed = True
    return changed


@cython.ccall
def _make_direct_global_single_byte_store_rhs_8616(
    codegen: CodegenBoundary8616,
    base_expr: CExpression,
    byte_rhs: object,
    byte_delta: cython.longlong,
) -> object | None:
    if not isinstance(byte_rhs, CExpression) or _rhs_has_obvious_side_effect_8616(byte_rhs):
        return None
    byte_value = CBinaryOp(
        "And",
        byte_rhs,
        CConstant(0xFF, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )
    if byte_delta == 0:
        preserved = CBinaryOp(
            "And",
            base_expr,
            CConstant(0xFF00, SimTypeShort(False), codegen=codegen),
            codegen=codegen,
        )
        return cast(object, CBinaryOp("Or", preserved, byte_value, codegen=codegen))
    preserved = CBinaryOp(
        "And",
        base_expr,
        CConstant(0x00FF, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )
    shifted = CBinaryOp(
        "Shl",
        byte_value,
        CConstant(8, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )
    return cast(object, CBinaryOp("Or", preserved, shifted, codegen=codegen))


def _direct_global_ref_covering_byte_8616(
    direct_by_offset: object,
    addr: cython.longlong,
) -> DirectGlobalSymbolRef8616 | None:
    ref: object
    addr &= 0xFFFF
    candidates = []
    for ref in direct_by_offset.values():
        ref_offset = int(ref.offset) & 0xFFFF
        ref_width = int(ref.width or 0)
        if ref_width <= 1:
            continue
        if ref_offset <= addr < ref_offset + ref_width:
            candidates.append(ref)
    if not candidates:
        for ref in direct_by_offset.values():
            ref_offset = int(ref.offset) & 0xFFFF
            ref_width = int(ref.width or 0)
            if ref_width <= 1:
                continue
            if 0 <= ((addr - ref_offset) & 0xFFFF) < ref_width:
                candidates.append(ref)
    if not candidates:
        return None
    candidates.sort(key=lambda item: int(item.width or 0))
    return candidates[0]


@cython.ccall
def _direct_global_delta_rhs_8616(
    codegen: CodegenBoundary8616,
    ref: DirectGlobalSymbolRef8616,
    delta: cython.longlong,
) -> CExpression | None:
    direct_expr: object
    direct_expr = _make_direct_global_symbol_expr_8616(codegen, ref, 2)
    if direct_expr is None or delta == 0:
        return None
    op = "Add" if delta > 0 else "Sub"
    return CBinaryOp(op, direct_expr, CConstant(abs(delta), SimTypeShort(False), codegen=codegen), codegen=codegen)


@cython.ccall
def _normalize_direct_global_word_update_rhs_8616(
    codegen: CodegenBoundary8616,
    ref: DirectGlobalSymbolRef8616,
    expr: object,
) -> object | None:
    direct_expr: object
    lhs_const: object
    rhs_const: object
    direct_expr = _make_direct_global_symbol_expr_8616(codegen, ref, 2)
    if direct_expr is None:
        return None
    identity = _direct_global_lvalue_identity_8616(expr, access_kind=SegmentAccessKind.READ)
    if identity == (ref.offset & 0xFFFF, 2):
        return cast(object, direct_expr)
    if _direct_global_word_byte_pair_source_8616(expr, ref):
        return cast(object, direct_expr)
    if not isinstance(expr, CBinaryOp) or expr.op not in {"Add", "Sub"}:
        return None
    rhs_const = _constant_int_8616(expr.rhs)
    if rhs_const is not None and _direct_global_word_byte_pair_source_8616(expr.lhs, ref):
        return cast(object, CBinaryOp(expr.op, direct_expr, expr.rhs, codegen=codegen))
    if expr.op == "Add":
        lhs_const = _constant_int_8616(expr.lhs)
        if lhs_const is not None and _direct_global_word_byte_pair_source_8616(expr.rhs, ref):
            return cast(object, CBinaryOp("Add", direct_expr, expr.lhs, codegen=codegen))
    return None


@cython.ccall
def _direct_global_word_byte_pair_source_8616(
    expr: object,
    ref: DirectGlobalSymbolRef8616,
    dirty_assignments: object = None,
) -> cython.bint:
    expr = _resolve_dirty_global_carrier_8616(expr, dirty_assignments)
    if not isinstance(expr, CBinaryOp) or expr.op not in {"Add", "Or"}:
        return False
    lhs = expr.lhs
    rhs = expr.rhs
    matched = (
        _is_direct_global_low_byte_ref_8616(lhs, ref, dirty_assignments=dirty_assignments)
        and _is_direct_global_shifted_high_byte_ref_8616(rhs, ref, dirty_assignments=dirty_assignments)
    ) or (
        _is_direct_global_low_byte_ref_8616(rhs, ref, dirty_assignments=dirty_assignments)
        and _is_direct_global_shifted_high_byte_ref_8616(lhs, ref, dirty_assignments=dirty_assignments)
    )
    _debug_direct_global_load_pair_candidate_8616(
        "word",
        expr,
        ref,
        matched,
        dirty_assignments=dirty_assignments,
    )
    return matched


@cython.ccall
def _is_direct_global_low_byte_ref_8616(
    expr: object,
    ref: DirectGlobalSymbolRef8616,
    *,
    dirty_assignments: object = None,
) -> cython.bint:
    identity = _direct_global_lvalue_identity_8616(expr, dirty_assignments=dirty_assignments, access_kind=SegmentAccessKind.READ)
    return identity == (ref.offset & 0xFFFF, 1)


@cython.ccall
def _is_direct_global_shifted_high_byte_ref_8616(
    expr: object,
    ref: DirectGlobalSymbolRef8616,
    *,
    dirty_assignments: object = None,
) -> cython.bint:
    expr = _resolve_dirty_global_carrier_8616(expr, dirty_assignments)
    if not isinstance(expr, CBinaryOp):
        return False
    lhs = expr.lhs
    rhs = expr.rhs
    identity = _direct_global_lvalue_identity_8616(lhs, dirty_assignments=dirty_assignments, access_kind=SegmentAccessKind.READ)
    if identity != (((ref.offset + 1) & 0xFFFF), 1):
        return False
    if expr.op == "Shl":
        return _constant_int_8616(rhs) == 8
    if expr.op == "Mul":
        return _constant_int_8616(rhs) == 0x100
    return False


@cython.ccall
def _direct_global_dword_word_pair_source_8616(
    expr: object,
    ref: DirectGlobalSymbolRef8616,
    dirty_assignments: object = None,
) -> cython.bint:
    expr = _resolve_dirty_global_carrier_8616(expr, dirty_assignments)
    if not isinstance(expr, CBinaryOp) or expr.op not in {"Add", "Or"}:
        return False
    lhs = expr.lhs
    rhs = expr.rhs
    matched = (
        _is_direct_global_low_word_ref_8616(lhs, ref, dirty_assignments=dirty_assignments)
        and _is_direct_global_shifted_high_word_ref_8616(rhs, ref, dirty_assignments=dirty_assignments)
    ) or (
        _is_direct_global_low_word_ref_8616(rhs, ref, dirty_assignments=dirty_assignments)
        and _is_direct_global_shifted_high_word_ref_8616(lhs, ref, dirty_assignments=dirty_assignments)
    )
    _debug_direct_global_load_pair_candidate_8616(
        "dword",
        expr,
        ref,
        matched,
        dirty_assignments=dirty_assignments,
    )
    return matched


@cython.ccall
def _debug_direct_global_load_pair_candidate_8616(
    kind: object,
    expr: object,
    ref: DirectGlobalSymbolRef8616,
    matched: cython.bint,
    *,
    dirty_assignments: object = None,
) -> None:
    if not os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOAD_PAIRS"):
        return
    expr_text = _debug_c_repr_8616(expr)
    if ref.name not in {"cszMenu", "clPause"} and "mem_0160" not in expr_text and "mem_0132" not in expr_text:
        return
    lhs = expr.lhs if isinstance(expr, CBinaryOp) else None
    rhs = expr.rhs if isinstance(expr, CBinaryOp) else None
    log.warning(
        "[seg-global-load-pair] kind=%s ref=%s offset=%#x width=%d matched=%s expr=%s lhs=%s lhs_id=%r rhs=%s rhs_id=%r",
        kind,
        ref.name,
        ref.offset & 0xFFFF,
        ref.width,
        matched,
        expr_text,
        type(lhs).__name__,
        _direct_global_lvalue_identity_8616(lhs, dirty_assignments=dirty_assignments, access_kind=SegmentAccessKind.READ),
        type(rhs).__name__,
        _direct_global_lvalue_identity_8616(rhs, dirty_assignments=dirty_assignments, access_kind=SegmentAccessKind.READ),
    )


@cython.ccall
def _is_direct_global_low_word_ref_8616(
    expr: object,
    ref: DirectGlobalSymbolRef8616,
    *,
    dirty_assignments: object = None,
) -> cython.bint:
    identity = _direct_global_lvalue_identity_8616(expr, dirty_assignments=dirty_assignments, access_kind=SegmentAccessKind.READ)
    return identity == (ref.offset & 0xFFFF, 2)


@cython.ccall
def _is_direct_global_shifted_high_word_ref_8616(
    expr: object,
    ref: DirectGlobalSymbolRef8616,
    *,
    dirty_assignments: object = None,
) -> cython.bint:
    expr = _resolve_dirty_global_carrier_8616(expr, dirty_assignments)
    if not isinstance(expr, CBinaryOp):
        return False
    lhs = expr.lhs
    rhs = expr.rhs
    identity = _direct_global_lvalue_identity_8616(lhs, dirty_assignments=dirty_assignments, access_kind=SegmentAccessKind.READ)
    if identity != (((ref.offset + 2) & 0xFFFF), 2):
        return False
    if expr.op == "Shl":
        return _constant_int_8616(rhs) == 16
    if expr.op == "Mul":
        return _constant_int_8616(rhs) == 0x10000
    return False


@cython.ccall
def _materialize_direct_global_load_pair_expr_8616(
    codegen: CodegenBoundary8616,
    node: object,
    evidence_by_offset: object,
    direct_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
    *,
    dirty_assignments: object = None,
) -> CExpression | None:
    direct_expr: object
    expr: object
    item: object
    predicate: object
    width: object
    candidate = _resolve_dirty_global_carrier_8616(node, dirty_assignments)
    if not isinstance(candidate, CBinaryOp) or candidate.op not in {"Add", "Or"}:
        return None
    direct_expr = _materialize_direct_ref_load_pair_expr_8616(
        codegen,
        candidate,
        direct_by_offset,
        stats,
        dirty_assignments=dirty_assignments,
    )
    if direct_expr is not None:
        return direct_expr
    for width, predicate in (
        (2, _direct_global_word_byte_pair_source_8616),
        (4, _direct_global_dword_word_pair_source_8616),
    ):
        for item in evidence_by_offset.values():
            if operator.ne(int(item.width), width):
                continue
            ref = DirectGlobalSymbolRef8616(
                offset=item.offset & 0xFFFF,
                name=item.name,
                relative_disp=0,
                width=width,
                max_relative_disp=0,
            )
            if not predicate(candidate, ref, dirty_assignments):
                continue
            expr = _make_direct_global_symbol_expr_8616(codegen, ref, width)
            if expr is None:
                continue
            stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
            return expr
    return None


@cython.ccall
def _materialize_direct_ref_load_pair_expr_8616(
    codegen: CodegenBoundary8616,
    node: object,
    direct_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
    *,
    dirty_assignments: object = None,
) -> CExpression | None:
    expr: object
    _offset: object
    ref: object
    width: object
    for (_offset, width), ref in direct_by_offset.items():
        if width == 2:
            matched = _direct_global_word_byte_pair_source_8616(node, ref, dirty_assignments)
        elif width == 4:
            matched = _direct_global_dword_word_pair_source_8616(node, ref, dirty_assignments)
        else:
            continue
        if not matched:
            continue
        expr = _make_direct_global_symbol_expr_8616(codegen, ref, width)
        if expr is None:
            continue
        stats.direct_symbol_materialized_count += 1
        stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
        return expr
    return None


@cython.ccall
def _prune_redundant_high_byte_stores_in_list_8616(
    statements: object,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    comparison_expr_by_ref: object,
    stats: SegmentedGlobalLoadStats8616,
    process_statement: Callable[[object], None],
) -> cython.bint:
    """Remove adjacent proven redundant high-byte stores in one list."""
    word_ref: object
    changed = False
    copies: dict[CopyKey8616, object] = {}
    index = 0
    while index + 1 < len(statements):
        word_ref, word_rhs = _direct_global_word_assignment_8616(
            statements[index],
            codegen,
            direct_by_offset,
            comparison_expr_by_ref=comparison_expr_by_ref,
        )
        if word_ref is None or not _is_direct_global_high_byte_projection_store_8616(
            statements[index + 1],
            word_ref,
            word_rhs,
            copies,
        ):
            if word_ref is not None and _remove_direct_global_high_byte_for_initializer_8616(
                statements[index + 1],
                word_ref,
                word_rhs,
                copies,
            ):
                stats.direct_symbol_store_materialized_count += 1
                stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
                changed = True
            process_statement(statements[index])
            _record_assignment_copy_8616(_assignment_statement_8616(statements[index]) or statements[index], copies)
            index += 1
            continue
        del statements[index + 1]
        stats.direct_symbol_store_materialized_count += 1
        stats.record(SegmentedGlobalLoadDecision8616.MATERIALIZED)
        changed = True
        continue
    if index < len(statements):
        process_statement(statements[index])
        _record_assignment_copy_8616(_assignment_statement_8616(statements[index]) or statements[index], copies)
    return changed


def _remove_direct_global_redundant_high_byte_stores_8616(
    root: CStatements,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Remove proven redundant high-byte stores once per mutable C-AST object."""

    changed = False
    visited_nodes: set[cython.longlong] = set()
    comparison_expr_by_ref: dict[DirectGlobalSymbolRef8616, CExpression | None] = {}

    def process_statements(node: object) -> None:
        """Walk a dynamic boundary: angr codegen statement-node attributes."""
        statements: object

        nonlocal changed
        node_identity = id(node)
        if node_identity in visited_nodes:
            return
        visited_nodes.add(node_identity)
        statements = getattr(node, "statements", None)
        if isinstance(statements, list) and _prune_redundant_high_byte_stores_in_list_8616(
            statements,
            codegen,
            direct_by_offset,
            comparison_expr_by_ref,
            stats,
            process_statements,
        ):
            changed = True
        _walk_statement_container_children_8616(node, process_statements)

    process_statements(root)
    return changed


@cython.ccall
def _direct_global_word_assignment_8616(
    stmt: object,
    codegen: CodegenBoundary8616,
    direct_by_offset: object,
    *,
    comparison_expr_by_ref: object = None,
) -> tuple[DirectGlobalSymbolRef8616 | None, object | None]:
    """Resolve one direct word store, preferring its exact storage identity."""
    assignment: object
    identity: object
    ref: object
    replacement: object

    assignment = _assignment_statement_8616(stmt)
    if assignment is None:
        return None, None
    lhs = assignment.lhs
    identity = _direct_global_lvalue_identity_8616(lhs)
    if identity is not None:
        ref = direct_by_offset.get(identity)
        if ref is not None and int(ref.width) == 2:
            return ref, assignment.rhs
        return None, None
    if isinstance(lhs, CExpression) and not isinstance(lhs, CVariable | CIndexedVariable):
        return None, None
    for ref in direct_by_offset.values():
        if int(ref.width) != 2:
            continue
        if comparison_expr_by_ref is None:
            replacement = _make_direct_global_symbol_expr_8616(codegen, ref, 2)
        else:
            if ref not in comparison_expr_by_ref:
                comparison_expr_by_ref[ref] = _make_direct_global_symbol_expr_8616(codegen, ref, 2)
            replacement = comparison_expr_by_ref[ref]
        if replacement is not None and _same_c_expression_8616(lhs, replacement):
            return ref, assignment.rhs
    return None, None


@cython.ccall
def _is_direct_global_high_byte_projection_store_8616(
    stmt: object,
    ref: DirectGlobalSymbolRef8616,
    word_rhs: object,
    copies: object = None,
) -> cython.bint:
    assignment: object
    high_identity: object
    word_const: object
    word_range: object
    assignment = _assignment_statement_8616(stmt)
    if assignment is None:
        return False
    high_identity = _direct_global_lvalue_identity_8616(assignment.lhs)
    if high_identity is None:
        return False
    high_addr, high_width = high_identity
    if high_width != 1 or operator.ne((high_addr & 0xFFFF), ((ref.offset + 1) & 0xFFFF)):
        return False
    rhs = _resolve_expr_copies_8616(assignment.rhs, copies)
    rhs_const = _constant_int_8616(rhs)
    word_const = _constant_int_8616(_resolve_expr_copies_8616(word_rhs, copies))
    if rhs_const == 0 and word_const is not None and 0 <= int(word_const) <= 0xFF:
        return True
    rhs_range = _unsigned_expr_range_8616(rhs, copies)
    word_range = _unsigned_expr_range_8616(word_rhs, copies)
    if rhs_range == (0, 0) and word_range is not None and 0 <= word_range[0] <= word_range[1] <= 0xFF:
        return True
    if not isinstance(rhs, CBinaryOp) or rhs.op != "Shr":
        return False
    shift = _constant_int_8616(rhs.rhs)
    if shift != 8:
        return False
    projected = rhs.lhs
    return (word_rhs is not None and _same_c_expression_8616(projected, word_rhs)) or operator.eq(_direct_global_update_delta_8616(ref, projected), _direct_global_update_delta_8616(ref, word_rhs))


@cython.ccall
def _remove_direct_global_high_byte_for_initializer_8616(
    stmt: object,
    ref: DirectGlobalSymbolRef8616,
    word_rhs: object,
    copies: object = None,
) -> cython.bint:
    """Clear a dynamic angr codegen initializer that only mirrors a materialized global.

    Dynamic boundary: arbitrary angr codegen statement nodes expose initializer at runtime.
    """
    initializer: object

    initializer = getattr(stmt, "initializer", None)
    if initializer is None:
        return False
    if not _is_direct_global_high_byte_projection_store_8616(initializer, ref, word_rhs, copies):
        return False
    try:
        # Dynamic boundary: arbitrary angr codegen statement nodes expose initializer at runtime.
        typing.cast(typing.Any, stmt).initializer = None
    except Exception:
        return False
    return True


@cython.ccall
def _resolve_expr_copies_8616(node: object, copies: object, depth: cython.longlong = 0) -> object:
    if node is None or not copies or depth > 16:
        return node
    resolved = _resolve_copy_8616(node, copies)
    if resolved is not node:
        return _resolve_expr_copies_8616(resolved, copies, depth + 1)
    if isinstance(node, CBinaryOp):
        lhs = _resolve_expr_copies_8616(node.lhs, copies, depth + 1)
        rhs = _resolve_expr_copies_8616(node.rhs, copies, depth + 1)
        if lhs is not node.lhs or rhs is not node.rhs:
            # Dynamic boundary: angr C AST nodes carry codegen context opportunistically.
            return CBinaryOp(node.op, lhs, rhs, codegen=node.codegen)
    return node


@cython.ccall
def _unsigned_and_mask_range_8616(node: CBinaryOp) -> object:
    """Return the masked range when an And operand is a non-negative mask."""
    lhs_const: object
    rhs_const: object
    lhs_const = _constant_int_8616(node.lhs)
    rhs_const = _constant_int_8616(node.rhs)
    if lhs_const is not None and int(lhs_const) >= 0:
        return 0, int(lhs_const)
    if rhs_const is not None and int(rhs_const) >= 0:
        return 0, int(rhs_const)
    return None


@cython.ccall
def _unsigned_arith_range_8616(
    node: CBinaryOp,
    lhs: object,
    rhs: object,
) -> object:
    """Combine operand ranges for the arithmetic ops we prove."""
    shift: object
    if node.op == "Shr" and lhs is not None:
        shift = _constant_int_8616(node.rhs)
        if shift is not None and int(shift) >= 0 and lhs[0] >= 0:
            return lhs[0] >> int(shift), lhs[1] >> int(shift)
    if lhs is None or rhs is None:
        return None
    if node.op == "Sub":
        return lhs[0] - rhs[1], lhs[1] - rhs[0]
    if node.op == "Add":
        return lhs[0] + rhs[0], lhs[1] + rhs[1]
    if node.op == "Mul":
        products = (lhs[0] * rhs[0], lhs[0] * rhs[1], lhs[1] * rhs[0], lhs[1] * rhs[1])
        return min(products), max(products)
    return None


@cython.ccall
def _unsigned_expr_range_8616(
    node: object,
    copies: object = None,
    depth: cython.longlong = 0,
) -> object:
    const: object
    masked: object
    if node is None or depth > 16:
        return None
    node = _resolve_expr_copies_8616(node, copies, depth)
    const = _constant_int_8616(node)
    if const is not None:
        return int(const), int(const)
    if isinstance(node, CBinaryOp) and str(node.op).startswith("Cmp"):
        return 0, 1
    if not isinstance(node, CBinaryOp):
        return None
    if node.op == "And":
        masked = _unsigned_and_mask_range_8616(node)
        if masked is not None:
            return masked
    lhs = _unsigned_expr_range_8616(node.lhs, copies, depth + 1)
    rhs = _unsigned_expr_range_8616(node.rhs, copies, depth + 1)
    return _unsigned_arith_range_8616(node, lhs, rhs)


@cython.ccall
def _direct_global_update_delta_8616(ref: DirectGlobalSymbolRef8616, expr: object) -> int | None:
    rhs_const: object
    if not isinstance(expr, CBinaryOp) or expr.op not in {"Add", "Sub"}:
        return None
    rhs_const = _constant_int_8616(expr.rhs)
    if rhs_const is None:
        return None
    lhs = expr.lhs
    identity = _direct_global_lvalue_identity_8616(lhs, access_kind=SegmentAccessKind.READ)
    if identity != (ref.offset & 0xFFFF, 2):
        return None
    delta = int(rhs_const)
    return delta if expr.op == "Add" else -delta


@cython.ccall
def _assignment_statement_8616(node: object) -> CAssignment | None:
    if isinstance(node, CAssignment):
        return node
    if isinstance(node, CExpressionStatement):
        expr = node.expr
        if isinstance(expr, CAssignment):
            return expr
    return None


@cython.ccall
def _direct_memory_cvar_identity_8616(node: object) -> object:
    if not isinstance(node, CVariable):
        return None
    variable = node.variable
    if not isinstance(variable, SimMemoryVariable):
        return None
    addr = variable.addr
    width = variable.size
    if not isinstance(addr, int) or not isinstance(width, int):
        return None
    return addr, width


@cython.ccall
def _direct_global_lvalue_identity_8616(
    node: object,
    *,
    dirty_assignments: object = None,
    access_kind: SegmentAccessKind = SegmentAccessKind.WRITE,
) -> object:
    """Match a direct object or a proven entry-DS helper of the requested access kind."""
    node = _resolve_dirty_global_carrier_8616(node, dirty_assignments)
    identity = _direct_memory_cvar_identity_8616(node)
    if identity is not None:
        return identity
    indexed_identity = _direct_indexed_global_identity_8616(node)
    if indexed_identity is not None:
        return indexed_identity
    if not isinstance(node, CFunctionCall):
        return None
    return _direct_helper_identity_8616(node, access_kind)


@cython.ccall
def _direct_helper_identity_8616(
    node: CFunctionCall,
    access_kind: SegmentAccessKind,
) -> tuple[int, int] | None:
    """Keep the selector until both the architectural segment and physical source agree."""
    helper = _segment_load_helper_8616(node)
    args = tuple(node.args or ())
    if helper is None or len(args) != 2:
        return None
    project = _codegen_project_optional_8616(node.codegen)
    if project is None or not _is_ds_segment_expr_8616(project, args[0]):
        return None
    offset = _constant_int_8616(args[1])
    if offset is None:
        return None
    address = int(offset) & 0xFFFF
    width = int(helper.width)
    if not may_lower_codegen_access_to_entry_ds_object_8616(
        node.codegen, node, access_kind=access_kind, segment_register="ds", offset=address, width=width,
    ):
        return None
    return address, width


@cython.ccall
def _collect_unique_dirty_assignment_rhs_8616(cfunc: object) -> dict[tuple[str, int | str], object]:
    assignment: object
    previous: object
    rhs: object
    key: object
    node: object
    root: object
    roots = _cfunc_roots_8616(cfunc)
    if not roots:
        return {}
    assignments: dict[tuple[str, int | str], object | None] = {}
    ambiguous: set[tuple[str, int | str]] = set()
    for root in roots:
        for node in _iter_c_nodes_deep_8616(root):
            assignment = _assignment_statement_8616(node)
            if assignment is None:
                continue
            keys = _dirty_expr_keys_8616(assignment.lhs)
            if not keys:
                continue
            rhs = assignment.rhs
            if _rhs_has_obvious_side_effect_8616(rhs):
                ambiguous.update(keys)
                continue
            for key in keys:
                previous = assignments.get(key)
                if previous is not None and previous is not rhs:
                    ambiguous.add(key)
                    assignments[key] = None
                    continue
                if key not in ambiguous:
                    assignments[key] = rhs
    return {key: rhs for key, rhs in builtins.iter(assignments.items()) if rhs is not None and key not in ambiguous}


@cython.ccall
def _resolve_dirty_global_carrier_8616(
    node: object,
    dirty_assignments: object,
    *,
    seen: object = None,
) -> object:
    rhs: object
    key: object
    if not dirty_assignments:
        return node
    keys = _dirty_expr_keys_8616(node)
    if not keys:
        return node
    if seen is None:
        seen = set()
    for key in keys:
        if key in seen:
            continue
        rhs = dirty_assignments.get(key)
        if rhs is None:
            continue
        seen.add(key)
        return _resolve_dirty_global_carrier_8616(rhs, dirty_assignments, seen=seen)
    return node


@cython.ccall
def _dirty_expr_keys_8616(node: object) -> tuple[tuple[str, int | str], ...]:
    """Return keys from dynamic angr codegen dirty-expression metadata.

    Dynamic boundary: angr codegen dirty expressions expose helper identifiers at runtime.
    """
    name: object
    value: object
    attr: object
    key: object

    if not isinstance(node, CDirtyExpression):
        return ()
    dirty = node.dirty
    keys: list[tuple[str, int | str]] = []
    for attr in ("varid", "idx", "oident"):
        value = getattr(dirty, attr, None)
        if isinstance(value, (int, str)):
            keys.append((attr, value))
    name = getattr(dirty, "name", None)
    if isinstance(name, str) and name:
        keys.append(("name", _normalized_cvariable_name_8616(name)))
    expr_idx = node.idx
    if isinstance(expr_idx, (int, str)):
        keys.append(("expr_idx", expr_idx))
    seen: set[tuple[str, int | str]] = set()
    ordered: list[tuple[str, int | str]] = []
    for key in keys:
        if key in seen:
            continue
        seen.add(key)
        ordered.append(key)
    return tuple(ordered)


def _debug_remaining_segmented_global_load_nodes_8616(cfunc: object) -> None:
    """Log remaining loads from a dynamic boundary: angr codegen dirty-expression metadata."""
    helper: object
    node: object
    root: object

    if not os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"):
        return
    for root in _cfunc_roots_8616(cfunc):
        for node in _iter_c_nodes_deep_8616(root):
            if isinstance(node, CFunctionCall):
                helper = _segment_load_helper_8616(node)
                if helper is None:
                    continue
                args = tuple(node.args or ())
                offset = _constant_int_8616(args[1]) if len(args) == 2 else None
                if offset not in {306, 308, 352}:
                    continue
                log.warning(
                    "[seg-global-loads-remaining] helper=%s offset=%r node=%s arg_types=%s",
                    helper.helper_name,
                    offset,
                    _debug_source_8616(node),
                    tuple(type(arg).__name__ for arg in iter(args)),
                )
                continue
            if not isinstance(node, CDirtyExpression):
                continue
            try:
                rendered = _debug_c_repr_8616(node)
            except Exception:
                rendered = repr(node)
            if "SEG_U" not in rendered:
                continue
            dirty = node.dirty
            log.warning(
                "[seg-global-loads-remaining] dirty=%s dirty_type=%s keys=%s attrs=%s",
                rendered,
                type(dirty).__name__,
                _dirty_expr_keys_8616(node),
                {
                    name: getattr(dirty, name, None)
                    for name in iter(("name", "varid", "idx", "oident", "reg", "reg_offset", "bits", "size"))
                },
            )


@cython.ccall
def _direct_indexed_global_identity_8616(node: object) -> object:
    index_value: object
    if not isinstance(node, CIndexedVariable):
        return None
    base = node.variable
    if not isinstance(base, CVariable):
        return None
    variable = base.variable
    if not isinstance(variable, SimMemoryVariable):
        return None
    base_addr = variable.addr
    width = variable.size
    index_value = _constant_int_8616(node.index)
    if not isinstance(base_addr, int) or not isinstance(width, int) or index_value is None:
        return None
    if width == 4 and int(index_value) in {0, 1}:
        return (base_addr + int(index_value) * 2) & 0xFFFF, 2
    return (base_addr + int(index_value) * width) & 0xFFFF, width


def _direct_ref_for_cvariable_8616(
    node: CVariable,
    direct_by_offset: object,
) -> DirectGlobalSymbolRef8616 | None:
    exact: object
    widened: object
    widened_width: object
    variable = node.variable
    if not isinstance(variable, SimMemoryVariable):
        return None
    addr = variable.addr
    width = variable.size
    if not isinstance(addr, int) or not isinstance(width, int):
        return None
    exact = direct_by_offset.get((addr & 0xFFFF, width))
    if exact is not None:
        return exact
    if width != 1:
        name = variable.name
        widened_base_refs = tuple(
            ref
            for ref in builtins.iter(direct_by_offset.values())
            if ref.relative_disp == 0
            and operator.eq((ref.offset & 0xFFFF), (addr & 0xFFFF))
            and operator.eq(_sanitize_identifier_8616(ref.name), name)
            and operator.eq(ref.width + ref.max_relative_disp, width)
        )
        return widened_base_refs[0] if len(widened_base_refs) == 1 else None
    name = variable.name
    if isinstance(name, str) and re.fullmatch(r"mem_[0-9a-fA-F]{4,}", name) is None:
        return None
    for widened_width in (2, 4):
        widened = direct_by_offset.get((addr & 0xFFFF, widened_width))
        if widened is not None:
            return widened
    return None


@cython.ccall
def materialize_compare_register_global_carriers_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    synthetic_globals: SyntheticGlobalsBoundary8616,
    cod_metadata: CodMetadataBoundary8616 = None,
) -> cython.bint:
    """Materialize compare-register carriers from proven global evidence."""
    function: object

    stats = SegmentedGlobalLoadStats8616()
    function = _active_function_8616(project, codegen)
    summaries = _function_instruction_summaries_8616(project, function) if function is not None else []
    compare_evidence = recover_compare_register_global_carriers_8616(summaries)
    named_evidence = _collect_named_global_evidence_8616(project, codegen, synthetic_globals, cod_metadata=cod_metadata)
    stats.raw_fact_count = len(summaries)
    stats.compare_register_raw_fact_count = len(compare_evidence)
    stats.normalized_fact_count = len(compare_evidence)
    stats.classified_fact_count = len(compare_evidence)
    stats.compare_register_classified_count = len(compare_evidence)
    changed = materialize_compare_register_global_carriers_from_evidence_8616(
        project,
        codegen,
        named_evidence,
        compare_evidence,
        stats=stats,
    )
    _store_stats_8616(codegen, stats)
    return changed


def materialize_indexed_segmented_global_loads_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    cod_metadata: CodMetadataBoundary8616 = None,
) -> cython.bint:
    """Materialize indexed DS global loads and stores from lowering evidence."""
    function: object
    previous_read_record: object
    previous_record: object

    stats = SegmentedGlobalLoadStats8616()
    function = _active_function_8616(project, codegen)
    summaries = _function_instruction_summaries_8616(project, function) if function is not None else []
    far_pointer_evidence = recover_far_pointer_segmented_load_evidence_8616(project, function)
    far_pointer_result = materialize_far_pointer_segmented_loads_8616(codegen, far_pointer_evidence)
    codegen._inertia_far_pointer_segmented_load_stats_8616 = far_pointer_result.stats
    _seg_global_debug_log_8616("[seg-far-pointer-loads] evidence=%s stats=%s", far_pointer_evidence, far_pointer_result.stats)
    if far_pointer_result.stats.classified_fact_count > 0 and far_pointer_result.stats.materialized_count == 0:
        raise PipelineHardError("classified far-pointer segmented loads were not materialized")
    near_pointer_facts = collect_near_pointer_argument_facts_8616(function, project=project)
    indexed_evidence = recover_indexed_segmented_global_evidence_8616(
        summaries,
        cod_metadata,
        near_pointer_facts=near_pointer_facts,
    )
    direct_refs = _collect_direct_global_symbol_refs_8616(cod_metadata, summaries)
    address_refs = _collect_global_address_symbol_refs_8616(cod_metadata, summaries)
    address_literals = _collect_global_address_literal_evidence_8616(cod_metadata, summaries)
    load_site_evidence = recover_indexed_segmented_global_load_site_evidence_8616(project, function)
    store_evidence = recover_indexed_segmented_global_store_evidence_8616(project, function)
    codegen._inertia_indexed_global_store_evidence_8616 = store_evidence
    evidence = _unify_sidecar_free_indexed_evidence_8616(
        indexed_evidence,
        _indexed_evidence_from_direct_symbol_refs_8616(tuple(direct_refs) + tuple(address_refs)),
        store_evidence,
    )
    layout_evidence = collect_project_global_object_layout_evidence_8616(project)
    if not layout_evidence.closed:
        raise PipelineHardError(
            "project indexed-global object-layout Widening evidence did not close"
        )
    source_evidence = collect_project_global_object_source_evidence_8616(
        project,
        layout_evidence,
    )
    evidence, source_evidence = merge_global_object_source_evidence_8616(
        evidence,
        source_evidence,
    )
    codegen._inertia_project_global_object_source_evidence_8616 = source_evidence
    if (
        source_evidence.classified_fact_count > 0
        and source_evidence.materialized_count == 0
    ):
        raise PipelineHardError(
            "project source-family facts classified without indexed-global "
            f"materialization raw={source_evidence.raw_fact_count} "
            f"normalized={source_evidence.normalized_fact_count} "
            f"classified={source_evidence.classified_fact_count} "
            f"failures={source_evidence.failure_count}"
        )
    evidence = _augment_indexed_evidence_with_project_layouts_8616(evidence, layout_evidence)
    record_cod_global_storage_identities_8616(
        codegen,
        cod_metadata if isinstance(cod_metadata, CODProcMetadata) else None,
        tuple(
            CodGlobalStorageSurface8616(
                offset=item.base_offset & 0xFFFF,
                width=item.width,
                canonical_name=_sanitize_identifier_8616(item.name),
            )
            for item in iter(evidence)
        ),
    )
    codegen._inertia_indexed_global_evidence_8616 = evidence
    _seg_global_debug_log_8616(
        "[seg-global-indexed] layout_census=%s layouts=%s evidence=%s load_site_evidence=%s "
        "store_evidence=%s",
        (
            layout_evidence.raw_fact_count,
            layout_evidence.normalized_fact_count,
            layout_evidence.classified_fact_count,
            layout_evidence.materialized_count,
            layout_evidence.failure_count,
        ),
        tuple(
            (
                hex(layout.address.offset & 0xFFFF),
                layout.element_width,
                layout.field_offsets,
                hex(layout.family_base_offset & 0xFFFF),
            )
            for layout in iter(layout_evidence.layouts)
        ),
        tuple(
            (
                hex(item.base_offset & 0xFFFF),
                item.width,
                item.name,
                item.relative_disp,
                item.aggregate_type_name,
            )
            for item in iter(evidence)
        ),
                tuple(
                    (
                        hex(fact.base_offset & 0xFFFF),
                        fact.width,
                        fact.index_stack_offset,
                        fact.index_shift,
                        hex(fact.ins_addr),
                        tuple(
                            (store.stack_offset, store.width, hex(store.ins_addr))
                            for store in iter(fact.stack_stores)
                        ),
                    )
                    for fact in iter(load_site_evidence)
                ),
        tuple(
            (
                hex(fact.base_offset & 0xFFFF),
                fact.width,
                fact.index_stack_offset,
                fact.index_shift,
                None
                if fact.source_base_offset is None
                else hex(fact.source_base_offset & 0xFFFF),
                fact.source_width,
                fact.source_index_stack_offset,
                fact.source_index_shift,
                fact.source_stack_offset,
                fact.source_stack_width,
            )
            for fact in iter(store_evidence)
        ),
    )
    stats.raw_fact_count = len(summaries)
    stats.indexed_raw_fact_count = len(evidence)
    stats.indexed_load_site_raw_fact_count = len(load_site_evidence)
    stats.direct_symbol_raw_fact_count = len(direct_refs) + len(address_refs)
    stats.indexed_store_lvalue_raw_fact_count = len(store_evidence)
    stats.normalized_fact_count = len(evidence)
    stats.classified_fact_count = len(evidence)
    stats.indexed_classified_count = len(evidence)
    consumed_load_sites: list[IndexedSegmentedGlobalLoadSiteEvidence8616] = []
    changed = bool(far_pointer_result.changed)
    changed |= bool(materialize_indexed_segmented_global_loads_from_evidence_8616(
        project,
        codegen,
        evidence,
        load_site_evidence=load_site_evidence,
        store_evidence=store_evidence,
        address_literals=address_literals,
        stats=stats,
        consumed_load_sites=consumed_load_sites,
    ))
    changed |= bool(materialize_callee_global_object_interface_8616(
        project,
        codegen,
        layout_evidence,
        _two_byte_global_struct_type_8616,
    ))
    changed |= bool(materialize_project_bounded_global_arrays_8616(
        project,
        codegen,
        evidence,
    ))
    if consumed_load_sites:
        # Dynamic angr codegen boundary: retain typed Lowering proof across rebuilds.
        previous_read_record = getattr(
            codegen,
            "_inertia_indexed_global_read_carrier_record_8616",
            None,
        )
        previous_read_evidence = (
            previous_read_record.evidence
            if isinstance(
                previous_read_record,
                IndexedGlobalReadCarrierMaterializationRecord8616,
            )
            else ()
        )
        previous_raw = (
            previous_read_record.raw_fact_count
            if isinstance(
                previous_read_record,
                IndexedGlobalReadCarrierMaterializationRecord8616,
            )
            else 0
        )
        previous_normalized = (
            previous_read_record.normalized_fact_count
            if isinstance(
                previous_read_record,
                IndexedGlobalReadCarrierMaterializationRecord8616,
            )
            else 0
        )
        previous_classified = (
            previous_read_record.classified_fact_count
            if isinstance(
                previous_read_record,
                IndexedGlobalReadCarrierMaterializationRecord8616,
            )
            else 0
        )
        previous_materialized = (
            previous_read_record.materialized_count
            if isinstance(
                previous_read_record,
                IndexedGlobalReadCarrierMaterializationRecord8616,
            )
            else 0
        )
        previous_failures = (
            previous_read_record.failure_count
            if isinstance(
                previous_read_record,
                IndexedGlobalReadCarrierMaterializationRecord8616,
            )
            else 0
        )
        consumed = tuple(dict.fromkeys(consumed_load_sites))
        codegen._inertia_indexed_global_read_carrier_record_8616 = (
            IndexedGlobalReadCarrierMaterializationRecord8616(
                evidence=tuple(dict.fromkeys(tuple(previous_read_evidence) + tuple(consumed))),
                raw_fact_count=previous_raw + len(load_site_evidence),
                normalized_fact_count=previous_normalized + len(load_site_evidence),
                classified_fact_count=previous_classified + len(consumed),
                materialized_count=previous_materialized + len(consumed),
                failure_count=previous_failures,
            )
        )
    if stats.indexed_materialized_count > 0:
        # Dynamic angr codegen boundary: retain Lowering evidence across idempotent replays.
        previous_record = getattr(codegen, "_inertia_indexed_global_materialization_record_8616", None)
        previous_evidence = (
            previous_record.evidence
            if isinstance(previous_record, IndexedSegmentedGlobalMaterializationRecord8616)
            else ()
        )
        previous_count = (
            previous_record.materialized_count
            if isinstance(previous_record, IndexedSegmentedGlobalMaterializationRecord8616)
            else 0
        )
        codegen._inertia_indexed_global_materialization_record_8616 = (
            IndexedSegmentedGlobalMaterializationRecord8616(
                evidence=tuple(dict.fromkeys(tuple(previous_evidence) + tuple(evidence))),
                materialized_count=previous_count + stats.indexed_materialized_count,
            )
        )
    _store_stats_8616(codegen, stats)
    return changed


@cython.ccall
def recover_indexed_segmented_global_evidence_8616(
    summaries: object,
    cod_metadata: CodMetadataBoundary8616,
    *,
    near_pointer_facts: object = (),
) -> object:
    """Recover indexed global load evidence from instruction summaries and optional sidecar refs."""
    actual_width: object
    base_offset: object
    cod_width: object
    insn: object
    name: object
    relative_disp: object

    cod_refs = _cod_indexed_global_refs_8616(cod_metadata)
    near_pointer_accesses = {
        (fact.dereference_ins_addr, fact.access_width_bytes)
        for fact in iter(near_pointer_facts)
    }
    binary_refs: list[tuple[cython.longlong, cython.longlong]] = []
    for insn in summaries:
        if (
            insn.op0_kind == "indexed_mem"
            and isinstance(insn.op0_value, int)
            and (insn.address, int(insn.op0_size or 2)) not in near_pointer_accesses
        ):
            binary_refs.append((int(insn.op0_value) & 0xFFFF, int(insn.op0_size or 2)))
        if (
            insn.op1_kind == "indexed_mem"
            and isinstance(insn.op1_value, int)
            and (insn.address, int(insn.op1_size or 2)) not in near_pointer_accesses
        ):
            binary_refs.append((int(insn.op1_value) & 0xFFFF, int(insn.op1_size or 2)))
    if not cod_refs:
        _seg_global_debug_log_8616(
            "[seg-global-indexed] using generic binary identities cod_refs=%s binary_refs=%s",
            cod_refs,
            tuple(binary_refs),
        )
        return _sidecar_free_indexed_global_evidence_8616(binary_refs)
    if operator.ne(len(cod_refs), len(binary_refs)):
        _seg_global_debug_log_8616(
            "[seg-global-indexed] refused mismatched sidecar join cod_refs=%s binary_refs=%s",
            cod_refs,
            tuple(binary_refs),
        )
        return ()
    recovered: list[IndexedSegmentedGlobalEvidence8616] = []
    for (base_offset, actual_width), (name, relative_disp, cod_width) in zip(binary_refs, cod_refs, strict=False):
        recovered.append(
            IndexedSegmentedGlobalEvidence8616(
                base_offset=base_offset,
                name=name,
                relative_disp=relative_disp,
                width=int(actual_width or cod_width or 2),
            )
        )
    return tuple(recovered)


@cython.ccall
def _sidecar_free_indexed_global_evidence_8616(
    binary_refs: object,
) -> tuple[IndexedSegmentedGlobalEvidence8616, ...]:
    """Name exact binary-proven indexed DS identities without guessing source metadata."""
    base_offset: object
    width: object

    recovered: list[IndexedSegmentedGlobalEvidence8616] = []
    for base_offset, width in dict.fromkeys(binary_refs):
        normalized_base = int(base_offset) & 0xFFFF
        normalized_width = int(width or 2)
        if normalized_width <= 0:
            continue
        recovered.append(
            IndexedSegmentedGlobalEvidence8616(
                base_offset=normalized_base,
                name=f"g_{normalized_base:04X}",
                relative_disp=0,
                width=normalized_width,
            )
        )
    return tuple(recovered)


def _indexed_segmented_global_load_site_from_operand_8616(
    insn: CapstoneInstructionView8616,
    operand: CapstoneOperandView8616,
    register_stack_indices: object,
    *,
    destination_register: object = None,
    consumer: IndexedSegmentedGlobalLoadConsumer8616 = IndexedSegmentedGlobalLoadConsumer8616.REGISTER,
) -> IndexedSegmentedGlobalLoadSiteEvidence8616 | None:
    """Create one exact indexed DS load fact from a typed memory operand."""
    destination_domain: object
    memory: object

    memory = operand.memory
    if operator.ne(operand.kind, X86_OP_MEM) or memory is None:
        return None
    segment_name = _direct_stack_move_segment_name_8616(insn.raw, memory.segment)
    base_name = _direct_stack_move_register_name_8616(insn.raw, memory.base)
    index_name = _direct_stack_move_register_name_8616(insn.raw, memory.index)
    index_sources = tuple(
        source
        for name in iter((base_name, index_name))
        if name is not None
        for source in iter((register_stack_indices.get(name),))
        if source is not None
    )
    if (
        segment_name != "ds"
        or not isinstance(memory.displacement, int)
        or operand.size not in {1, 2}
        or not isinstance(insn.address, int)
        or len(index_sources) != 1
    ):
        return None
    stack_offset, stack_width, shift = index_sources[0]
    destination_domain = (
        register_domain_for_name(destination_register)
        if destination_register is not None
        else None
    )
    normalized_destination = (
        destination_domain.name.lower()
        if destination_domain is not None
        else destination_register.lower() if destination_register is not None else None
    )
    return IndexedSegmentedGlobalLoadSiteEvidence8616(
        base_offset=memory.displacement & 0xFFFF,
        width=operand.size,
        index_stack_offset=stack_offset,
        index_shift=shift,
        ins_addr=insn.address,
        destination_register=normalized_destination,
        index_stack_width=stack_width,
        consumer=consumer,
    )


@cython.dataclasses.dataclass
class _IndexedLoadSiteCollector8616:
    """Per-block typed Capstone scan for indexed DS load-site evidence."""

    recovered: object = field(default_factory=list)
    reg_stack_index: object = field(default_factory=dict)
    reg_indexed_load: object = field(default_factory=dict)

    @cython.ccall
    def process_block_8616(self, project: object, block: object) -> None:
        """Reset per-block carriers and scan the decoded instructions."""
        wrapper: object
        self.reg_stack_index = {}
        self.reg_indexed_load = {}
        for wrapper in _capstone_insns_for_direct_global_update_8616(project, block):
            self.process_insn_8616(_capstone_instruction_view_8616(wrapper))

    @cython.ccall
    def process_insn_8616(self, insn: CapstoneInstructionView8616) -> None:
        """Dispatch one typed instruction view to its evidence arm."""
        comparison_load: object
        direct_push_load: object
        reg_name: object
        operand: object
        operands = insn.operands
        insn_id = insn.instruction_id
        if insn_id == X86_INS_PUSH and len(operands) == 1:
            direct_push_load = _indexed_segmented_global_load_site_from_operand_8616(
                insn,
                operands[0],
                self.reg_stack_index,
                consumer=IndexedSegmentedGlobalLoadConsumer8616.DIRECT_STACK,
            )
            if direct_push_load is not None:
                self.recovered.append(direct_push_load)
            return
        if insn_id == X86_INS_MOV and len(operands) == 2:
            self._mov_arm_8616(insn, operands[0], operands[1])
            return
        if insn_id == X86_INS_CMP and len(operands) == 2:
            for operand in operands:
                comparison_load = _indexed_segmented_global_load_site_from_operand_8616(
                    insn,
                    operand,
                    self.reg_stack_index,
                    consumer=IndexedSegmentedGlobalLoadConsumer8616.COMPARISON,
                )
                if comparison_load is not None:
                    self.recovered.append(comparison_load)
            return
        if insn_id in {X86_INS_SHL, X86_INS_SAL} and len(operands) == 2:
            self._shift_arm_8616(insn, operands[0], operands[1])
            return
        if operands and operator.eq(operands[0].kind, X86_OP_REG):
            reg_name = _direct_stack_move_register_name_8616(insn.raw, operands[0].register)
            if reg_name is not None:
                self.reg_stack_index.pop(reg_name, None)
                _invalidate_register_storage_carriers_8616(self.reg_indexed_load, reg_name)

    @cython.ccall
    def _mov_arm_8616(
        self,
        insn: CapstoneInstructionView8616,
        dst: CapstoneOperandView8616,
        src: CapstoneOperandView8616,
    ) -> None:
        """Handle mov forms: stack-store append, stack seed, load, reg copy."""
        copied: object
        dst_name: object
        load_index: object
        load_site: object
        src_name: object
        stack_slot: object
        if operator.ne(dst.kind, X86_OP_REG):
            self._mov_stack_store_arm_8616(insn, dst, src)
            return
        dst_name = _direct_stack_move_register_name_8616(insn.raw, dst.register)
        if dst_name is None:
            return
        stack_slot = _stack_mem_operand_offset_width_8616(src.raw)
        if stack_slot is not None:
            stack_offset, stack_width = stack_slot
            self.reg_stack_index[dst_name] = (stack_offset, stack_width, 0)
            _invalidate_register_storage_carriers_8616(self.reg_indexed_load, dst_name)
            return
        if operator.eq(src.kind, X86_OP_MEM) and src.memory is not None:
            load_site = _indexed_segmented_global_load_site_from_operand_8616(
                insn,
                src,
                self.reg_stack_index,
                destination_register=dst_name,
            )
            if load_site is not None:
                self.recovered.append(load_site)
                _invalidate_register_storage_carriers_8616(self.reg_indexed_load, dst_name)
                self.reg_indexed_load[dst_name] = len(self.recovered) - 1
            else:
                _invalidate_register_storage_carriers_8616(self.reg_indexed_load, dst_name)
            self.reg_stack_index.pop(dst_name, None)
            return
        if operator.eq(src.kind, X86_OP_REG):
            src_name = _direct_stack_move_register_name_8616(insn.raw, src.register)
            copied = self.reg_stack_index.get(src_name) if src_name is not None else None
            if copied is not None:
                self.reg_stack_index[dst_name] = copied
            load_index = self.reg_indexed_load.get(src_name) if src_name is not None else None
            _invalidate_register_storage_carriers_8616(self.reg_indexed_load, dst_name)
            if load_index is not None:
                self.reg_indexed_load[dst_name] = load_index
            if copied is not None or load_index is not None:
                return
        self.reg_stack_index.pop(dst_name, None)
        _invalidate_register_storage_carriers_8616(self.reg_indexed_load, dst_name)

    @cython.ccall
    def _mov_stack_store_arm_8616(
        self,
        insn: CapstoneInstructionView8616,
        dst: CapstoneOperandView8616,
        src: CapstoneOperandView8616,
    ) -> None:
        """Attach a proven stack store to the register's pending load site."""
        load_index: object
        src_name: object
        stack_store: object
        stack_store = _stack_mem_operand_offset_width_8616(dst.raw)
        if stack_store is None or operator.ne(src.kind, X86_OP_REG):
            return
        src_name = _direct_stack_move_register_name_8616(insn.raw, src.register)
        load_index = self.reg_indexed_load.get(src_name) if src_name is not None else None
        if load_index is None:
            return
        stack_offset, stack_width = stack_store
        load = self.recovered[load_index]
        if operator.ne(load.width, stack_width) or not isinstance(insn.address, int):
            return
        store = IndexedSegmentedGlobalStackStore8616(
            stack_offset=int(stack_offset),
            width=int(stack_width),
            ins_addr=int(insn.address),
        )
        self.recovered[load_index] = replace(
            load,
            stack_stores=tuple(dict.fromkeys(tuple(load.stack_stores) + (store,))),
        )

    @cython.ccall
    def _shift_arm_8616(
        self,
        insn: CapstoneInstructionView8616,
        dst: CapstoneOperandView8616,
        amount: CapstoneOperandView8616,
    ) -> None:
        """Update or drop a register's indexed stack carrier on shl/sal."""
        previous: object
        reg_name: object
        if operator.ne(dst.kind, X86_OP_REG):
            return
        reg_name = _direct_stack_move_register_name_8616(insn.raw, dst.register)
        previous = self.reg_stack_index.get(reg_name) if reg_name is not None else None
        immediate = amount.immediate
        if reg_name is not None and previous is not None and isinstance(immediate, int) and immediate >= 0:
            stack_offset, stack_width, _old_shift = previous
            self.reg_stack_index[reg_name] = (stack_offset, stack_width, int(immediate))
        elif reg_name is not None:
            self.reg_stack_index.pop(reg_name, None)
        if reg_name is not None:
            _invalidate_register_storage_carriers_8616(self.reg_indexed_load, reg_name)


def _recover_indexed_segmented_global_load_site_evidence_uncached_8616(
    project: object,
    function: object,
) -> tuple[IndexedSegmentedGlobalLoadSiteEvidence8616, ...]:
    """Recover indexed DS load sites from one decoded binary surface."""
    block: object

    if project is None or function is None:
        return ()
    recovered: list[IndexedSegmentedGlobalLoadSiteEvidence8616] = []
    collector = _IndexedLoadSiteCollector8616()
    for block in _direct_global_update_blocks_8616(project, function):
        collector.process_block_8616(project, block)
    recovered.extend(collector.recovered)
    near_pointer_keys = {
        (fact.dereference_ins_addr, fact.access_width_bytes, fact.stack_offset)
        for fact in builtins.iter(collect_near_pointer_argument_facts_8616(function, project=project))
    }
    return tuple(
        fact
        for fact in builtins.iter(dict.fromkeys(recovered))
        if (fact.ins_addr, fact.width, fact.index_stack_offset) not in near_pointer_keys
    )


@cython.ccall
def recover_indexed_segmented_global_load_site_evidence_8616(
    project: ProjectBoundary8616,
    function: object,
) -> object:
    """Recover or reuse exact indexed DS load-site evidence."""

    return cast(
        tuple[IndexedSegmentedGlobalLoadSiteEvidence8616, ...],
        collect_function_binary_evidence_8616(
            project,
            function,
            kind=FunctionEvidenceKind8616.INDEXED_GLOBAL_LOAD_SITES,
            builder=_recover_indexed_segmented_global_load_site_evidence_uncached_8616,
        ),
    )


def _recover_far_pointer_segmented_load_evidence_uncached_8616(
    project: object,
    function: object,
) -> tuple[FarPointerSegmentedLoadEvidence8616, ...]:
    """Recover LES/LDS-backed segmented loads from decoded basic blocks."""
    block: object
    if project is None or function is None:
        return ()
    recovered: list[FarPointerSegmentedLoadEvidence8616] = []
    for block in _direct_global_update_blocks_8616(project, function):
        instructions = tuple(
            _capstone_instruction_view_8616(wrapper)
            for wrapper in builtins.iter(_capstone_insns_for_direct_global_update_8616(project, block))
        )
        recovered.extend(
            recover_far_pointer_segmented_loads_8616(
                instructions,
                register_name=_direct_stack_move_register_name_8616,
                segment_name=_direct_stack_move_segment_name_8616,
            )
        )
    return tuple(dict.fromkeys(recovered))


@cython.ccall
def recover_far_pointer_segmented_load_evidence_8616(
    project: ProjectBoundary8616,
    function: object,
) -> object:
    """Recover or reuse exact LES/LDS-backed segmented-load evidence."""
    return cast(
        tuple[FarPointerSegmentedLoadEvidence8616, ...],
        collect_function_binary_evidence_8616(
            project,
            function,
            kind=FunctionEvidenceKind8616.FAR_POINTER_SEGMENTED_LOADS,
            builder=_recover_far_pointer_segmented_load_evidence_uncached_8616,
        ),
    )


@cython.dataclasses.dataclass
class _IndexedStoreEvidenceCollector8616:
    """Per-block typed Capstone scan for indexed DS store evidence."""

    recovered: object = field(default_factory=list)
    reg_stack_index: object = field(default_factory=dict)
    reg_indexed_global: object = field(default_factory=dict)
    reg_signed_remainder: object = field(default_factory=dict)

    @cython.ccall
    def process_block_8616(self, project: object, block: object) -> None:
        """Reset per-block carriers and scan the decoded instructions."""
        wrapper: object
        self.reg_stack_index = {}
        self.reg_indexed_global = {}
        self.reg_signed_remainder = {}
        for wrapper in _capstone_insns_for_direct_global_update_8616(project, block):
            self.process_insn_8616(_capstone_instruction_view_8616(wrapper))

    @cython.ccall
    def process_insn_8616(self, insn: CapstoneInstructionView8616) -> None:
        """Dispatch one typed instruction view to its evidence arm."""
        alias: object
        operands = insn.operands
        insn_id = insn.instruction_id
        if insn_id == X86_INS_CWD:
            for alias in _signed_remainder_register_aliases_8616("dx"):
                self.reg_signed_remainder.pop(alias, None)
            return
        if insn_id == X86_INS_IDIV and len(operands) == 1:
            self._idiv_arm_8616(operands[0])
            return
        if (
            insn_id == X86_INS_INC
            and len(operands) == 1
            and operator.eq(operands[0].kind, X86_OP_REG)
            and self._inc_arm_8616(insn, operands[0])
        ):
            return
        if insn_id == X86_INS_MOV and len(operands) == 2:
            self._mov_arm_8616(insn, operands[0], operands[1])
            return
        if insn_id in {X86_INS_SHL, X86_INS_SAL} and len(operands) == 2:
            self._shift_arm_8616(insn, operands[0], operands[1])
            return
        if operands and operator.eq(operands[0].kind, X86_OP_REG):
            self._invalidate_dst_reg_8616(insn, operands[0])

    @cython.ccall
    def _invalidate_dst_reg_8616(
        self,
        insn: CapstoneInstructionView8616,
        dst: CapstoneOperandView8616,
    ) -> None:
        """Drop all carriers for a register overwritten by an untracked write."""
        reg_name: object
        alias: object
        reg_name = _direct_stack_move_register_name_8616(insn.raw, dst.register)
        if reg_name is None:
            return
        self.reg_stack_index.pop(reg_name, None)
        self.reg_indexed_global.pop(reg_name, None)
        for alias in _signed_remainder_register_aliases_8616(reg_name):
            self.reg_signed_remainder.pop(alias, None)

    @cython.ccall
    def _idiv_arm_8616(self, operand: CapstoneOperandView8616) -> None:
        """Track a signed dx remainder after a proven idiv shape."""
        dividend_slot: object
        divisor_slot: object
        alias: object
        divisor_slot = _stack_mem_operand_offset_width_8616(operand.raw)
        dividend_slot = self.reg_stack_index.get("ax")
        for alias in _signed_remainder_register_aliases_8616("dx"):
            self.reg_stack_index.pop(alias, None)
            self.reg_indexed_global.pop(alias, None)
            self.reg_signed_remainder.pop(alias, None)
        self.reg_stack_index.pop("ax", None)
        self.reg_indexed_global.pop("ax", None)
        if divisor_slot is None or dividend_slot is None:
            return
        divisor_offset, divisor_width = divisor_slot
        dividend_offset, dividend_width, dividend_shift = dividend_slot
        if divisor_width != 2 or dividend_width != 2 or dividend_shift != 0:
            return
        remainder = SignedRemainderStackSource8616(
            int(dividend_offset),
            int(divisor_offset),
            2,
        )
        for alias in _signed_remainder_register_aliases_8616("dx"):
            self.reg_signed_remainder[alias] = remainder

    @cython.ccall
    def _inc_arm_8616(self, insn: CapstoneInstructionView8616, operand: CapstoneOperandView8616) -> cython.bint:
        """Bump a tracked signed remainder through an inc; report applied."""
        register_name: object
        remainder_source: object
        alias: object
        register_name = _direct_stack_move_register_name_8616(
            insn.raw,
            operand.register,
        )
        remainder_source = self.reg_signed_remainder.get(register_name) if register_name is not None else None
        if register_name is None or remainder_source is None:
            return False
        adjusted = replace(remainder_source, post_adjust=remainder_source.post_adjust + 1)
        for alias in _signed_remainder_register_aliases_8616(register_name):
            self.reg_signed_remainder[alias] = adjusted
        return True

    @cython.ccall
    def _mov_arm_8616(
        self,
        insn: CapstoneInstructionView8616,
        dst: CapstoneOperandView8616,
        src: CapstoneOperandView8616,
    ) -> None:
        """Handle mov dst-reg carrier updates and dst-mem store evidence."""
        if operator.eq(dst.kind, X86_OP_REG):
            self._mov_dst_reg_arm_8616(insn, dst, src)
            return
        self._mov_dst_mem_arm_8616(insn, dst, src)

    @cython.ccall
    def _mov_dst_reg_arm_8616(
        self,
        insn: CapstoneInstructionView8616,
        dst: CapstoneOperandView8616,
        src: CapstoneOperandView8616,
    ) -> None:
        """Update register carriers for stack slots, indexed globals, copies."""
        copied: object
        copied_global: object
        dst_name: object
        mem: object
        src_name: object
        stack_slot: object
        alias: object
        dst_name = _direct_stack_move_register_name_8616(insn.raw, dst.register)
        if dst_name is None:
            return
        for alias in _signed_remainder_register_aliases_8616(dst_name):
            self.reg_signed_remainder.pop(alias, None)
        stack_slot = _stack_mem_operand_offset_width_8616(src.raw)
        if stack_slot is not None:
            stack_offset, stack_width = stack_slot
            self.reg_stack_index[dst_name] = (stack_offset, stack_width, 0)
            self.reg_indexed_global.pop(dst_name, None)
            return
        mem = src.memory
        if operator.eq(src.kind, X86_OP_MEM) and mem is not None:
            self._mov_dst_reg_mem_arm_8616(insn, dst_name, src, mem)
            return
        if operator.eq(src.kind, X86_OP_REG):
            src_name = _direct_stack_move_register_name_8616(insn.raw, src.register)
            copied = self.reg_stack_index.get(src_name) if src_name is not None else None
            if copied is not None:
                self.reg_stack_index[dst_name] = copied
                self.reg_indexed_global.pop(dst_name, None)
                return
            copied_global = self.reg_indexed_global.get(src_name) if src_name is not None else None
            if copied_global is not None:
                self.reg_indexed_global[dst_name] = copied_global
                self.reg_stack_index.pop(dst_name, None)
                return
        self.reg_stack_index.pop(dst_name, None)
        self.reg_indexed_global.pop(dst_name, None)

    @cython.ccall
    def _mov_dst_reg_mem_arm_8616(
        self,
        insn: CapstoneInstructionView8616,
        dst_name: object,
        src: CapstoneOperandView8616,
        mem: CapstoneMemoryView8616,
    ) -> None:
        """Seed an indexed-global carrier from a proven ds mem load."""
        base_name: object
        index_name: object
        segment_name = _direct_stack_move_segment_name_8616(insn.raw, mem.segment)
        displacement = mem.displacement
        access_width = src.size
        base_name = _direct_stack_move_register_name_8616(insn.raw, mem.base)
        index_name = _direct_stack_move_register_name_8616(insn.raw, mem.index)
        base_value = self.reg_stack_index.get(base_name) if base_name is not None else None
        index_value = self.reg_stack_index.get(index_name) if index_name is not None else None
        index_sources = [value for value in iter((base_value, index_value)) if value is not None]
        if (
            segment_name == "ds"
            and isinstance(displacement, int)
            and access_width in {1, 2}
            and len(index_sources) == 1
        ):
            stack_offset, _stack_width, shift = index_sources[0]
            self.reg_indexed_global[dst_name] = (
                int(displacement) & 0xFFFF,
                int(access_width),
                int(stack_offset),
                int(shift),
            )
            self.reg_stack_index.pop(dst_name, None)
            return
        self.reg_stack_index.pop(dst_name, None)
        self.reg_indexed_global.pop(dst_name, None)

    @cython.ccall
    def _mov_dst_mem_arm_8616(
        self,
        insn: CapstoneInstructionView8616,
        dst: CapstoneOperandView8616,
        src: CapstoneOperandView8616,
    ) -> None:
        """Append store evidence for a proven indexed ds destination."""
        base_name: object
        index_name: object
        mem: object
        if operator.ne(dst.kind, X86_OP_MEM):
            return
        width = dst.size
        if width not in {1, 2}:
            return
        mem = dst.memory
        if mem is None:
            return
        segment_name = _direct_stack_move_segment_name_8616(insn.raw, mem.segment)
        if segment_name != "ds":
            return
        displacement = mem.displacement
        ins_addr = insn.address
        if not isinstance(displacement, int) or not isinstance(ins_addr, int):
            return
        base_name = _direct_stack_move_register_name_8616(insn.raw, mem.base)
        index_name = _direct_stack_move_register_name_8616(insn.raw, mem.index)
        base_value = self.reg_stack_index.get(base_name) if base_name is not None else None
        index_value = self.reg_stack_index.get(index_name) if index_name is not None else None
        index_sources = [value for value in iter((base_value, index_value)) if value is not None]
        if len(index_sources) != 1:
            return
        stack_offset, _stack_width, shift = index_sources[0]
        self._append_store_evidence_8616(insn, src, displacement, ins_addr, width, stack_offset, shift)

    @cython.ccall
    def _append_store_evidence_8616(
        self,
        insn: CapstoneInstructionView8616,
        src: CapstoneOperandView8616,
        displacement: cython.longlong,
        ins_addr: cython.longlong,
        width: cython.longlong,
        stack_offset: cython.longlong,
        shift: cython.longlong,
    ) -> None:
        """Emit the typed store fact with proven source provenance."""
        source_global: object
        source_name: object
        source_stack: object
        source_name = _direct_stack_move_register_name_8616(insn.raw, src.register)
        source_global = self.reg_indexed_global.get(source_name) if source_name is not None else None
        source_base_offset = None
        source_width = None
        source_index_stack_offset = None
        source_index_shift = None
        if source_global is not None:
            (
                source_base_offset,
                source_width,
                source_index_stack_offset,
                source_index_shift,
            ) = source_global
        source_stack_offset = None
        source_stack_width = None
        source_stack = self.reg_stack_index.get(source_name) if source_name is not None else None
        if source_global is None and source_stack is not None:
            stack_source_offset, stack_source_width, stack_source_shift = source_stack
            if stack_source_shift == 0 and stack_source_width == width:
                source_stack_offset = int(stack_source_offset)
                source_stack_width = int(stack_source_width)
        source_signed_remainder = (
            self.reg_signed_remainder.get(source_name) if source_name is not None else None
        )
        self.recovered.append(
            IndexedSegmentedGlobalStoreEvidence8616(
                base_offset=int(displacement) & 0xFFFF,
                width=int(width),
                index_stack_offset=int(stack_offset),
                index_shift=int(shift),
                ins_addr=int(ins_addr),
                source_base_offset=source_base_offset,
                source_width=source_width,
                source_index_stack_offset=source_index_stack_offset,
                source_index_shift=source_index_shift,
                source_stack_offset=source_stack_offset,
                source_stack_width=source_stack_width,
                source_signed_remainder=source_signed_remainder,
            )
        )

    @cython.ccall
    def _shift_arm_8616(
        self,
        insn: CapstoneInstructionView8616,
        dst: CapstoneOperandView8616,
        amount: CapstoneOperandView8616,
    ) -> None:
        """Update or drop a register's indexed carrier on shl/sal."""
        previous: object
        reg_name: object
        if operator.ne(dst.kind, X86_OP_REG):
            return
        reg_name = _direct_stack_move_register_name_8616(insn.raw, dst.register)
        if reg_name is None:
            return
        previous = self.reg_stack_index.get(reg_name)
        immediate = amount.immediate
        if previous is not None and isinstance(immediate, int) and immediate >= 0:
            stack_offset, stack_width, _old_shift = previous
            self.reg_stack_index[reg_name] = (stack_offset, stack_width, int(immediate))
        else:
            self.reg_stack_index.pop(reg_name, None)
        self.reg_indexed_global.pop(reg_name, None)


def _recover_indexed_segmented_global_store_evidence_uncached_8616(
    project: object,
    function: object,
) -> tuple[IndexedSegmentedGlobalStoreEvidence8616, ...]:
    """Recover indexed DS stores from one decoded binary surface."""
    block: object

    if project is None or function is None:
        return ()
    recovered: list[IndexedSegmentedGlobalStoreEvidence8616] = []
    collector = _IndexedStoreEvidenceCollector8616()
    for block in _direct_global_update_blocks_8616(project, function):
        collector.process_block_8616(project, block)
    recovered.extend(collector.recovered)
    near_pointer_keys = {
        (fact.dereference_ins_addr, fact.access_width_bytes, fact.stack_offset)
        for fact in builtins.iter(collect_near_pointer_argument_facts_8616(function, project=project))
    }
    return tuple(
        fact
        for fact in builtins.iter(dict.fromkeys(recovered))
        if (fact.ins_addr, fact.width, fact.index_stack_offset) not in near_pointer_keys
    )


@cython.ccall
def recover_indexed_segmented_global_store_evidence_8616(
    project: ProjectBoundary8616,
    function: object,
) -> object:
    """Recover or reuse exact indexed DS store evidence."""

    return cast(
        tuple[IndexedSegmentedGlobalStoreEvidence8616, ...],
        collect_function_binary_evidence_8616(
            project,
            function,
            kind=FunctionEvidenceKind8616.INDEXED_GLOBAL_STORES,
            builder=_recover_indexed_segmented_global_store_evidence_uncached_8616,
        ),
    )


@cython.dataclasses.dataclass
class _IndexedGlobalMaterializeRun8616:
    """Run state for indexed segmented-global materialization over one cfunc."""

    project: ProjectBoundary8616
    codegen: CodegenBoundary8616
    evidence_by_base: object
    literals_by_offset: object
    load_sites_by_ins_addr: object
    load_site_evidence: object
    store_evidence: object
    stats: SegmentedGlobalLoadStats8616
    consumed_load_sites: object
    changed: cython.bint = False

    @cython.ccall
    def transform_8616(
        self,
        node: object,
        copies: object = None,
        *,
        access_kind: SegmentAccessKind = SegmentAccessKind.READ,
    ) -> object:
        """Materialize one expression node from indexed-global evidence."""
        indexed: object
        indexed = _materialize_indexed_global_expr_node_8616(
            self.project,
            self.codegen,
            node,
            self.evidence_by_base,
            self.literals_by_offset,
            load_sites_by_ins_addr=self.load_sites_by_ins_addr,
            copies=copies,
            stats=self.stats,
            consumed_load_sites=self.consumed_load_sites,
            access_kind=access_kind,
        )
        if indexed is None:
            return node
        _debug_segmented_global_materialized_8616("indexed", node, indexed)
        self.changed = True
        return _with_replacement_tags_8616(node, indexed) if isinstance(indexed, CExpression) else indexed

    @cython.ccall
    def transform_write_8616(self, node: object) -> object:
        """Materialize one node using assignment-destination access evidence."""
        return self.transform_8616(node, access_kind=SegmentAccessKind.WRITE)

    @cython.ccall
    def transform_assignment_lvalues_8616(
        self,
        root: object,
        query_index: StructuredAstQueryIndex8616,
    ) -> cython.bint:
        """Transform every assignment destination without losing its write role."""
        assignment: object
        query_index.require_root(root)
        lvalues_changed = False
        for assignment in query_index.assignments:
            lhs = assignment.lhs
            replacement = self.transform_write_8616(lhs)
            if replacement is not lhs:
                assignment.lhs = replacement
                lhs = replacement
                lvalues_changed = True
            if _replace_c_children_8616(lhs, self.transform_8616):
                lvalues_changed = True
        return lvalues_changed

    @staticmethod
    def _is_read_child_8616(parent: object, attr: object) -> cython.bint:
        """Keep assignment destinations out of the generic read traversal."""
        return not (isinstance(parent, CAssignment) and attr == "lhs")

    def process_root_8616(self, root: object) -> cython.bint:
        """Run the indexed-global pass chain over one root."""
        run_pass: object
        query_session = StructuredAstQuerySession8616(root)
        root_changed = False
        new_root = self.transform_8616(root)
        if new_root is not root:
            root_changed = True
            query_session.record_mutation(True)
        passes: tuple[Callable[[StructuredAstQueryIndex8616], cython.bint], ...] = (
            lambda q: _materialize_indexed_global_word_store_pairs_8616(
                root,
                self.project,
                self.codegen,
                self.evidence_by_base,
                self.store_evidence,
                self.stats,
                query_index=q,
            ),
            lambda q: _materialize_indexed_global_store_assignments_from_instruction_evidence_8616(
                root,
                self.codegen,
                self.evidence_by_base,
                self.store_evidence,
                self.stats,
                query_index=q,
            ),
            lambda q: self.transform_assignment_lvalues_8616(root, q),
            lambda q: isinstance(root, CStatements) and _replace_c_children_8616(
                root,
                self.transform_8616,
                should_process_child=self._is_read_child_8616,
            ),
            lambda q: _materialize_indexed_global_word_store_lvalues_8616(
                root,
                self.codegen,
                self.evidence_by_base,
                self.store_evidence,
                self.stats,
                query_index=q,
            ),
            lambda q: _materialize_indexed_global_byte_store_lvalues_8616(
                root,
                self.codegen,
                self.evidence_by_base,
                self.store_evidence,
                self.stats,
                query_index=q,
            ),
            lambda q: _remove_indexed_global_store_source_carriers_8616(
                root,
                self.evidence_by_base,
                self.store_evidence,
                self.stats,
                query_index=q,
            ),
        )
        for run_pass in passes:
            pass_changed = run_pass(query_session.current())
            query_session.record_mutation(bool(pass_changed))
            if pass_changed:
                root_changed = True
        aggregate_promoted_count = _promote_stack_assignment_aggregate_types_8616(
            self.codegen,
            root,
            self.load_site_evidence,
        )
        if aggregate_promoted_count:
            self.stats.indexed_stack_aggregate_type_promoted_count += aggregate_promoted_count
            root_changed = True
        aggregate_byte_cast_projected_count = _project_two_byte_aggregate_char_casts_8616(self.codegen, root)
        if aggregate_byte_cast_projected_count:
            self.stats.indexed_stack_aggregate_byte_cast_projected_count += aggregate_byte_cast_projected_count
            root_changed = True
        query_session.record_mutation(
            bool(aggregate_promoted_count or aggregate_byte_cast_projected_count)
        )
        query_session.stats()
        if root_changed:
            self.changed = True
        return root_changed


def materialize_indexed_segmented_global_loads_from_evidence_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    evidence: object,
    *,
    load_site_evidence: object = (),
    store_evidence: object = (),
    address_literals: object = (),
    stats: SegmentedGlobalLoadStats8616 | None = None,
    consumed_load_sites: object = None,
) -> cython.bint:
    """Materialize indexed global expressions from pre-collected evidence."""
    cfunc: object
    root: object

    if stats is None:
        stats = SegmentedGlobalLoadStats8616()
    if not evidence and not address_literals:
        stats.record_indexed(IndexedSegmentedGlobalDecision8616.REFUSED_NO_EVIDENCE)
        return False
    cfunc = codegen.cfunc
    if cfunc is None:
        stats.record_indexed(IndexedSegmentedGlobalDecision8616.REFUSED_NO_CFUNC)
        return False
    evidence_by_base = {(item.base_offset & 0xFFFF, item.width): item for item in iter(evidence)}
    stats.indexed_store_affine_source_raw_fact_count += sum(
        1
        for fact in iter(store_evidence)
        if isinstance(fact.source_base_offset, int)
        and isinstance(fact.source_width, int)
        and isinstance(fact.source_index_stack_offset, int)
        and isinstance(fact.source_index_shift, int)
    )
    load_sites_by_ins_addr = {item.ins_addr: item for item in iter(load_site_evidence)}
    literals_by_offset = {item.offset & 0xFFFF: item for item in iter(address_literals)}
    run = _IndexedGlobalMaterializeRun8616(
        project=project,
        codegen=codegen,
        evidence_by_base=evidence_by_base,
        literals_by_offset=literals_by_offset,
        load_sites_by_ins_addr=load_sites_by_ins_addr,
        load_site_evidence=load_site_evidence,
        store_evidence=store_evidence,
        stats=stats,
        consumed_load_sites=consumed_load_sites,
    )
    changed = run.changed
    for root in tuple(_cfunc_roots_8616(cfunc)):
        if root not in _cfunc_roots_8616(cfunc):
            continue
        if run.process_root_8616(root):
            _sync_cfunc_statement_roots_8616(cfunc, root)
    changed = run.changed
    if (
        stats.indexed_store_affine_source_classified_count > 0
        and stats.indexed_store_affine_source_materialized_count == 0
    ):
        raise PipelineHardError(
            "classified affine indexed-global store sources were not materialized"
        )
    if (
        stats.indexed_store_instruction_classified_count > 0
        and stats.indexed_store_instruction_materialized_count == 0
    ):
        raise PipelineHardError(
            "classified instruction-backed indexed-global stores were not materialized"
        )
    return changed


@cython.dataclasses.dataclass
class _IndexedGlobalExprCtx8616:
    """Shared context for indexed-global expression materialization arms."""

    project: ProjectBoundary8616
    codegen: CodegenBoundary8616
    evidence_by_base: object
    literals_by_offset: object
    copies: object
    stats: SegmentedGlobalLoadStats8616 | None

    @cython.ccall
    def record_materialized_8616(self) -> None:
        """Record a successful indexed materialization in shared stats."""
        if self.stats is not None:
            self.stats.record_indexed(IndexedSegmentedGlobalDecision8616.MATERIALIZED)

    @cython.ccall
    def record_refused_shape_8616(self) -> None:
        """Record a shape-mismatch refusal in shared stats."""
        if self.stats is not None:
            self.stats.record_indexed(IndexedSegmentedGlobalDecision8616.REFUSED_SHAPE_MISMATCH)


@cython.ccall
def _indexed_expr_stride_value_8616(
    ctx: _IndexedGlobalExprCtx8616, arg_expr: object, width: cython.longlong
) -> object | None:
    """Try stride-evidence value materialization for an offset expression."""
    stride_matched: object
    value_expr: object
    stride_matched = _match_indexed_offset_expr_with_stride_8616(arg_expr, copies=ctx.copies)
    if stride_matched is None:
        return None
    base_offset, stride, index_expr = stride_matched
    value_expr = _make_indexed_global_value_from_stride_evidence_8616(
        ctx.codegen,
        ctx.evidence_by_base,
        base_offset,
        stride,
        index_expr,
        width,
    )
    if value_expr is not None:
        ctx.record_materialized_8616()
    return value_expr


@cython.ccall
def _indexed_expr_tail_8616(
    ctx: _IndexedGlobalExprCtx8616, matched: object, width: cython.longlong, debug_arg: object
) -> object | None:
    """Resolve a matched (base, [width,] index) tuple into the final indexed value."""
    indexed: object
    item: object
    if matched is None:
        _debug_indexed_expr_refusal_8616(
            "indexed_expr_shape",
            debug_arg,
            width=width,
            evidence_keys=tuple(sorted(ctx.evidence_by_base)),
        )
        ctx.record_refused_shape_8616()
        return None
    if len(matched) == 3:
        base_offset, matched_width, index_expr = matched
    else:
        base_offset, index_expr = matched
        matched_width = width
    if not isinstance(base_offset, int) or not isinstance(matched_width, int):
        ctx.record_refused_shape_8616()
        return None
    item = _indexed_evidence_for_base_stride_8616(ctx.evidence_by_base, base_offset, matched_width)
    if item is None:
        return None
    indexed = _make_indexed_global_value_expr_8616(ctx.codegen, item, index_expr, ctx.evidence_by_base)
    if indexed is None:
        return None
    ctx.record_materialized_8616()
    return indexed


@cython.ccall
def _indexed_direct_offset_expr_8616(
    ctx: _IndexedGlobalExprCtx8616, arg: object, width: cython.longlong
) -> object | None:
    """Materialize a constant-offset segment helper argument."""
    direct_expr: object
    direct_offset: object
    item: object
    direct_offset = _constant_int_8616(arg)
    if direct_offset is None:
        return None
    item = ctx.evidence_by_base.get((direct_offset & 0xFFFF, width))
    if item is None:
        return None
    direct_expr = _make_direct_global_symbol_expr_8616(
        ctx.codegen,
        DirectGlobalSymbolRef8616(
            offset=item.base_offset & 0xFFFF,
            name=item.name,
            relative_disp=int(item.relative_disp),
            width=width,
            max_relative_disp=max(0, int(item.relative_disp)),
        ),
        width,
    )
    if direct_expr is None:
        return None
    ctx.record_materialized_8616()
    return cast(object, direct_expr)


@cython.ccall
def _indexed_near_pointer_expr_8616(
    ctx: _IndexedGlobalExprCtx8616, arg: object
) -> object | None:
    """Materialize a near-pointer table element or ds load."""
    near_pointer_element: object
    near_pointer_load: object
    near_pointer_element = _near_pointer_table_element_from_ds_offset_8616(
        ctx.codegen,
        arg,
        ctx.evidence_by_base,
    )
    if near_pointer_element is not None:
        ctx.record_materialized_8616()
        return cast(object, near_pointer_element)
    near_pointer_load = _near_pointer_table_element_from_ds_load_8616(
        ctx.project,
        ctx.codegen,
        arg,
        ctx.evidence_by_base,
        copies=ctx.copies,
    )
    if near_pointer_load is not None:
        ctx.record_materialized_8616()
        return near_pointer_load
    return None


@cython.ccall
def _indexed_stride_address_expr_8616(
    ctx: _IndexedGlobalExprCtx8616, arg: object
) -> object | None:
    """Materialize an indexed global address from stride evidence."""
    address_expr: object
    stride_matched: object
    stride_matched = _match_indexed_offset_expr_with_stride_8616(arg, copies=ctx.copies)
    if stride_matched is None:
        return None
    base_offset, stride, index_expr = stride_matched
    address_expr = _make_indexed_global_address_from_stride_evidence_8616(
        ctx.codegen,
        ctx.evidence_by_base,
        base_offset,
        stride,
        index_expr,
    )
    if address_expr is None:
        return None
    ctx.record_materialized_8616()
    return address_expr


@cython.ccall
def _indexed_expr_segment_helper_arm_8616(
    ctx: _IndexedGlobalExprCtx8616, args: object, segment_helper: SegmentLoadHelper8616
) -> object | None:
    """Materialize a segment-load helper call into an indexed global value."""
    direct_expr: object
    matched: object
    value_expr: object
    if segment_helper.width == 1:
        value_expr = _indexed_expr_stride_value_8616(ctx, args[1], segment_helper.width)
        if value_expr is not None:
            return value_expr
    matched = _match_indexed_offset_expr_8616(
        args[1],
        segment_helper.width,
        copies=ctx.copies,
    )
    width = segment_helper.width
    if matched is None:
        matched = _match_indexed_offset_expr_for_evidence_8616(args[1], ctx.evidence_by_base, copies=ctx.copies)
        if matched is not None:
            _base_offset, width, _index_expr = matched
    if matched is None:
        direct_expr = _indexed_direct_offset_expr_8616(ctx, args[1], segment_helper.width)
        if direct_expr is not None:
            return direct_expr
    if matched is None:
        value_expr = _indexed_expr_stride_value_8616(ctx, args[1], segment_helper.width)
        if value_expr is not None:
            return value_expr
    return _indexed_expr_tail_8616(ctx, matched, width, args[1])


@cython.ccall
def _indexed_expr_segment_pointer_arm_8616(
    ctx: _IndexedGlobalExprCtx8616, args: object
) -> object | None:
    """Materialize a segment-pointer helper call into an indexed global address."""
    address_expr: object
    direct_offset: object
    indexed: object
    item: object
    literal: object
    matched: object
    near_pointer_expr: object
    direct_offset = _constant_int_8616(args[1])
    if direct_offset is not None:
        literal = (ctx.literals_by_offset or {}).get(direct_offset & 0xFFFF)
        if literal is not None:
            ctx.record_materialized_8616()
            char_ptr = SimTypePointer(SimTypeChar(False))
            return cast(
                object,
                CConstant(0, char_ptr, reference_values={char_ptr: literal.value}, codegen=ctx.codegen),
            )
        address_expr = _make_direct_global_address_from_evidence_8616(
            ctx.codegen,
            ctx.evidence_by_base,
            direct_offset,
        )
        if address_expr is not None:
            ctx.record_materialized_8616()
            return address_expr
    near_pointer_expr = _indexed_near_pointer_expr_8616(ctx, args[1])
    if near_pointer_expr is not None:
        return near_pointer_expr
    matched = _match_indexed_offset_expr_for_evidence_8616(args[1], ctx.evidence_by_base, copies=ctx.copies)
    if matched is None:
        address_expr = _indexed_stride_address_expr_8616(ctx, args[1])
        if address_expr is not None:
            return address_expr
        _debug_indexed_expr_refusal_8616(
            "segment_pointer_offset_shape",
            args[1],
            evidence_keys=tuple(sorted(ctx.evidence_by_base)),
        )
        ctx.record_refused_shape_8616()
        return None
    base_offset, width, index_expr = matched
    item = _indexed_evidence_for_base_stride_8616(ctx.evidence_by_base, base_offset, width)
    if item is None:
        return None
    indexed = _make_indexed_global_value_expr_8616(
        ctx.codegen,
        item,
        index_expr,
        ctx.evidence_by_base,
        allow_unregistered_for_address=True,
    )
    if indexed is None:
        return None
    ctx.record_materialized_8616()
    if isinstance(indexed, CExpression):
        return cast(object, CUnaryOp("Reference", indexed, codegen=ctx.codegen))
    return None


@cython.ccall
def _indexed_expr_memory_helper_arm_8616(
    ctx: _IndexedGlobalExprCtx8616, args: object, memory_helper: MemoryPointerHelper8616
) -> object | None:
    """Materialize a memory-pointer helper call into an indexed global value."""
    byte_matched: object
    matched: object
    stride_matched: object
    typed_field_expr: object
    value_expr: object
    matched = _match_indexed_pointer_expr_8616(args[0], memory_helper.width, copies=ctx.copies)
    width = memory_helper.width
    if matched is None:
        if memory_helper is MemoryPointerHelper8616.MEM_U8:
            byte_matched = _match_indexed_global_byte_address_8616(args[0], ctx.evidence_by_base, copies=ctx.copies)
            if byte_matched is not None:
                base_offset, index_expr = byte_matched
                typed_field_expr = _make_indexed_global_byte_field_expr_from_reference_8616(
                    ctx.codegen,
                    args[0],
                    base_offset,
                    index_expr,
                    ctx.evidence_by_base,
                )
                if typed_field_expr is not None:
                    ctx.record_materialized_8616()
                    return typed_field_expr
                value_expr = _make_indexed_global_value_from_stride_evidence_8616(
                    ctx.codegen,
                    ctx.evidence_by_base,
                    base_offset,
                    2,
                    index_expr,
                    memory_helper.width,
                )
                if value_expr is not None:
                    ctx.record_materialized_8616()
                    return value_expr
        stride_matched = _match_indexed_pointer_expr_with_stride_8616(args[0], copies=ctx.copies)
        if stride_matched is not None:
            base_offset, stride, index_expr = stride_matched
            value_expr = _make_indexed_global_value_from_stride_evidence_8616(
                ctx.codegen,
                ctx.evidence_by_base,
                base_offset,
                stride,
                index_expr,
                memory_helper.width,
            )
            if value_expr is not None:
                ctx.record_materialized_8616()
                return value_expr
    return _indexed_expr_tail_8616(ctx, matched, width, args[0])


@cython.ccall
def _indexed_load_site_materialized_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    node: object,
    evidence_by_base: object,
    load_sites_by_ins_addr: object,
    copies: object,
    consumed_load_sites: object,
    stats: object,
) -> object | None:
    """Materialize a READ node joined to an exact runtime load site."""
    load_site_expr: object
    load_site_expr = _indexed_global_load_from_site_evidence_8616(
        project,
        codegen,
        node,
        evidence_by_base,
        load_sites_by_ins_addr or {},
        copies=copies,
        consumed_load_sites=consumed_load_sites,
    )
    if load_site_expr is None:
        return None
    if stats is not None:
        stats.record_indexed(IndexedSegmentedGlobalDecision8616.MATERIALIZED)
        stats.indexed_load_site_materialized_count += 1
    return load_site_expr


@cython.ccall
def _indexed_byte_pair_load_materialized_8616(
    codegen: CodegenBoundary8616,
    node: object,
    evidence_by_base: object,
    copies: object,
    stats: object,
) -> object | None:
    """Materialize a READ node rebuilt from a proven byte-pair load."""
    byte_pair_load: object
    byte_pair_load = _indexed_word_load_from_byte_pair_8616(
        codegen,
        node,
        evidence_by_base,
        copies=copies,
    )
    if byte_pair_load is None:
        return None
    if stats is not None:
        stats.record_indexed(IndexedSegmentedGlobalDecision8616.MATERIALIZED)
    return cast(object, byte_pair_load)


@cython.ccall
def _indexed_helper_access_allowed_8616(
    codegen: CodegenBoundary8616,
    node: object,
    helper_args: object,
    segment_helper: object,
    access_kind: SegmentAccessKind,
) -> cython.bint:
    """Gate helper lowering on proven entry-DS object access."""
    if segment_helper is not None:
        return may_lower_codegen_access_to_entry_ds_object_8616(
            codegen,
            node,
            segment_register="ds",
            offset=_constant_int_8616(helper_args[1]),
            width=segment_helper.width,
            access_kind=access_kind,
        )
    return may_lower_codegen_address_to_entry_ds_object_8616(
        codegen,
        node,
        segment_register="ds",
    )


@cython.ccall
def _indexed_expr_node_tail_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    node: object,
    evidence_by_base: object,
    literals_by_offset: object,
    copies: object,
    stats: SegmentedGlobalLoadStats8616 | None,
    segment_helper: object,
    segment_pointer_helper: object,
) -> object | None:
    """Dispatch a function-call node to its indexed-global arm."""
    memory_helper: object
    if not isinstance(node, CFunctionCall):
        return None
    args: tuple[Any, ...] = tuple(cast(Iterable[Any], cast(Any, node).args or ()))
    ctx = _IndexedGlobalExprCtx8616(
        project=project,
        codegen=codegen,
        evidence_by_base=evidence_by_base,
        literals_by_offset=literals_by_offset,
        copies=copies,
        stats=stats,
    )
    if segment_helper is not None:
        return _indexed_expr_segment_helper_arm_8616(ctx, args, segment_helper)
    if segment_pointer_helper is not None:
        return _indexed_expr_segment_pointer_arm_8616(ctx, args)
    memory_helper = memory_pointer_helper_8616(node)
    if memory_helper is None or len(args) != 1:
        return None
    return _indexed_expr_memory_helper_arm_8616(ctx, args, memory_helper)


@cython.ccall
def _materialize_indexed_global_expr_node_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    node: object,
    evidence_by_base: object,
    literals_by_offset: object = None,
    *,
    load_sites_by_ins_addr: object = None,
    copies: object = None,
    stats: SegmentedGlobalLoadStats8616 | None = None,
    consumed_load_sites: object = None,
    access_kind: SegmentAccessKind = SegmentAccessKind.READ,
) -> object | None:
    """Lower one segmented-global helper expression for its typed access role."""
    byte_pair_expr: object
    load_site_expr: object
    segment_helper: object
    segment_pointer_helper: object
    segment_helper = _segment_load_helper_8616(node) if isinstance(node, CFunctionCall) else None
    segment_pointer_helper = _segment_pointer_helper_8616(node) if isinstance(node, CFunctionCall) else None
    if access_kind is SegmentAccessKind.READ:
        load_site_expr = _indexed_load_site_materialized_8616(
            project,
            codegen,
            node,
            evidence_by_base,
            load_sites_by_ins_addr,
            copies,
            consumed_load_sites,
            stats,
        )
        if load_site_expr is not None:
            return load_site_expr
    if segment_helper is not None or segment_pointer_helper is not None:
        helper_args: tuple[Any, ...] = tuple(cast(Iterable[Any], cast(Any, node).args or ()))
        if len(helper_args) != 2 or not _is_ds_segment_expr_8616(project, helper_args[0]):
            return None
        if not _indexed_helper_access_allowed_8616(
            codegen,
            node,
            helper_args,
            segment_helper,
            access_kind,
        ):
            return None

    if access_kind is SegmentAccessKind.READ:
        byte_pair_expr = _indexed_byte_pair_load_materialized_8616(
            codegen,
            node,
            evidence_by_base,
            copies,
            stats,
        )
        if byte_pair_expr is not None:
            return byte_pair_expr

    return _indexed_expr_node_tail_8616(
        project,
        codegen,
        node,
        evidence_by_base,
        literals_by_offset,
        copies,
        stats,
        segment_helper,
        segment_pointer_helper,
    )



def _runtime_indexed_global_load_site_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    node: object,
    load_sites_by_ins_addr: object,
    *,
    copies: object,
) -> object:
    """Join a runtime load site while retaining its exact index value view."""
    helper: object
    index_identity: object
    matched: object
    offset_expr: object

    helper = _segment_load_helper_8616(node) if isinstance(node, CFunctionCall) else None
    if helper is None:
        return None
    offset_expr = runtime_segment_access_offset_expr_8616(
        project,
        codegen,
        node,
        expected_space=MemSpace.DS,
        width=helper.width,
    )
    if offset_expr is None:
        return None
    matched = _match_indexed_offset_expr_with_stride_8616(offset_expr, copies=copies)
    if matched is None:
        return None
    base_offset, stride, index_expr = matched
    index_identity = _stack_index_identity_and_adjustment_8616(codegen, index_expr)
    if index_identity is None:
        return None
    index_base, index_offset, index_adjustment = index_identity
    candidates = tuple(
        site
        for site in builtins.iter(load_sites_by_ins_addr.values())
        if operator.eq(site.base_offset & 0xFFFF, base_offset & 0xFFFF)
        and operator.eq(site.width, helper.width)
        and operator.eq(site.index_stack_offset, index_offset)
        and site.index_shift >= 0
        and operator.eq(1 << site.index_shift, stride)
        and index_base == "bp"
        and index_adjustment == 0
    )
    if not candidates:
        return None
    candidate_ins_addrs = frozenset(site.ins_addr for site in iter(candidates))
    if not may_lower_codegen_access_to_entry_ds_object_8616(
        codegen,
        node,
        instruction_addrs=candidate_ins_addrs,
        segment_register="ds",
        offset=None,
        width=helper.width, access_kind=SegmentAccessKind.READ,
    ):
        return None
    return min(candidates, key=lambda site: site.ins_addr), index_expr


@cython.ccall
def _indexed_global_load_from_site_evidence_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    node: object,
    evidence_by_base: object,
    load_sites_by_ins_addr: object,
    *,
    copies: object,
    consumed_load_sites: object = None,
) -> object | None:
    """Materialize a raw or runtime access joined to exact load-site evidence.

    Either join names DS storage only when the segment access policy proves the
    load site reads the entry DS object; an unproven or missing fact keeps the
    explicit segmented access.
    """
    index_expr: object
    item: object
    projection: object
    runtime_match: object

    if not load_sites_by_ins_addr:
        return None
    runtime_match = _runtime_indexed_global_load_site_8616(
        project,
        codegen,
        node,
        load_sites_by_ins_addr,
        copies=copies,
    )
    if runtime_match is None:
        if not isinstance(node, CUnaryOp) or node.op != "Dereference":
            return None
        ins_addrs = {
            ins_addr
            for child in builtins.iter(_iter_c_nodes_deep_8616(node))
            if (ins_addr := _statement_ins_addr_8616(child)) is not None
        }
        matching_sites = [
            load_sites_by_ins_addr[addr]
            for addr in iter(ins_addrs)
            if addr in load_sites_by_ins_addr
        ]
        if (
            len(matching_sites) != 1
            or matching_sites[0].consumer is IndexedSegmentedGlobalLoadConsumer8616.DIRECT_STACK
        ):
            return None
        site = matching_sites[0]
        if not may_lower_codegen_access_to_entry_ds_object_8616(
            codegen,
            node,
            instruction_addrs=frozenset((site.ins_addr,)),
            segment_register="ds",
            offset=None,
            width=site.width,
            access_kind=SegmentAccessKind.READ,
        ):
            return None
        index_expr = project_word_load_index_8616(
            _stack_cvar_for_offset_8616(codegen, site.index_stack_offset), site.index_stack_width,
        )
    else:
        site, index_expr = runtime_match
    item = evidence_by_base.get((site.base_offset & 0xFFFF, site.width))
    if item is None or index_expr is None or site.index_shift < 0 or site.index_shift > 4:
        return None
    materialized = _make_indexed_global_value_from_stride_evidence_8616(
        codegen,
        evidence_by_base,
        site.base_offset,
        1 << site.index_shift,
        index_expr,
        site.width,
    )
    access = match_stable_ds_es_linear_global_access_8616(node, project, codegen)
    projection = project_indexed_load_subview_8616(
        codegen,
        node,
        materialized,
        access,
        site_base_offset=site.base_offset,
        site_width=site.width,
    )
    if projection is not None and consumed_load_sites is not None:
        consumed_load_sites.append(site)
    return projection.expression if projection is not None else None


@cython.ccall
def _indexed_byte_pair_candidate_8616(
    low_expr: object,
    high_expr: object,
    evidence_by_base: object,
    copies: object,
) -> object:
    """Match one low/high byte-load pair against word evidence."""
    evidence: object
    high_match: object
    low_match: object
    low_match = _indexed_byte_load_match_8616(low_expr, evidence_by_base, copies=copies)
    high_match = _indexed_byte_load_match_8616(high_expr, evidence_by_base, copies=copies)
    if low_match is None or high_match is None:
        return None
    low_base, low_index = low_match
    high_base, high_index = high_match
    if operator.ne(((low_base + 1) & 0xFFFF), (high_base & 0xFFFF)):
        return None
    if not _same_c_expression_8616(low_index, high_index):
        return None
    evidence = evidence_by_base.get((low_base & 0xFFFF, 2))
    if evidence is None:
        return None
    return evidence, low_index


def _indexed_word_load_from_byte_pair_8616(
    codegen: CodegenBoundary8616,
    node: object,
    evidence_by_base: object,
    *,
    copies: object = None,
) -> CExpression | None:
    candidate: object
    high_expr: object
    low_expr: object
    if not isinstance(node, CBinaryOp) or node.op != "Or":
        return None

    def _shifted_high_byte(expr: object) -> object | None:
        if not isinstance(expr, CBinaryOp) or expr.op != "Shl":
            return None
        if _constant_int_8616(expr.rhs) != 8:
            return None
        return cast(object, expr.lhs)

    candidates = ((node.lhs, _shifted_high_byte(node.rhs)), (node.rhs, _shifted_high_byte(node.lhs)))
    for low_expr, high_expr in candidates:
        if high_expr is None:
            continue
        candidate = _indexed_byte_pair_candidate_8616(
            low_expr, high_expr, evidence_by_base, copies
        )
        if candidate is None:
            continue
        evidence, low_index = candidate
        indexed = _make_indexed_global_expr_8616(codegen, evidence, low_index)
        if isinstance(indexed, CExpression):
            return indexed
    return None


@cython.ccall
def _indexed_byte_load_match_8616(
    node: object,
    evidence_by_base: object,
    *,
    copies: object = None,
) -> object:
    matched: object
    node = _unwrap_codegen_expr_8616(node)
    memory_helper = memory_pointer_helper_8616(node)
    if memory_helper is MemoryPointerHelper8616.MEM_U8:
        if not isinstance(node, CFunctionCall):
            return None
        args = tuple(node.args or ())
        if len(args) != 1:
            return None
        matched = _match_indexed_pointer_expr_8616(args[0], 2, copies=copies)
        if matched is not None:
            return matched
        return _match_indexed_global_byte_address_8616(args[0], evidence_by_base, copies=copies)
    if not isinstance(node, CUnaryOp) or node.op != "Dereference":
        return None
    matched = _match_indexed_pointer_expr_8616(node.operand, 2, copies=copies)
    if matched is not None:
        return matched
    return _match_indexed_global_byte_address_8616(node.operand, evidence_by_base, copies=copies)


@cython.ccall
def _near_pointer_table_element_from_ds_offset_8616(
    codegen: CodegenBoundary8616,
    node: object,
    evidence_by_base: object,
) -> CExpression | None:
    evidence: object
    if not isinstance(node, CIndexedVariable):
        return None
    variable_expr = node.variable
    if not isinstance(variable_expr, CVariable):
        return None
    variable = variable_expr.variable
    if not isinstance(variable, SimMemoryVariable):
        return None
    base_addr = variable.addr
    width = variable.size
    raw_name = variable.name
    if not isinstance(base_addr, int) or int(width or 0) != 2 or not isinstance(raw_name, str):
        return None
    evidence = evidence_by_base.get((base_addr & 0xFFFF, 2))
    if evidence is None:
        return None
    name = _sanitize_identifier_8616(raw_name)
    if operator.ne(_sanitize_identifier_8616(evidence.name), name):
        return None
    record_global_declaration_spec_8616(
        codegen,
        ctype="char *",
        name=name,
        array_len=GlobalDeclarationArrayExtent8616.UNKNOWN,
    )
    return node


@cython.ccall
def _near_pointer_table_element_from_ds_load_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    node: object,
    evidence_by_base: object,
    *,
    copies: object = None,
) -> object | None:
    evidence: object
    matched: object
    segment_helper: object
    if not isinstance(node, CFunctionCall):
        return None
    segment_helper = _segment_load_helper_8616(node)
    if segment_helper is None or int(segment_helper.width) != 2:
        return None
    args = tuple(node.args or ())
    if len(args) != 2 or not _is_ds_segment_expr_8616(project, args[0]):
        return None
    if not may_lower_codegen_access_to_entry_ds_object_8616(
        codegen,
        node,
        segment_register="ds",
        offset=None,
        width=2, access_kind=SegmentAccessKind.READ,
    ):
        return None
    matched = _match_indexed_offset_expr_for_evidence_8616(args[1], evidence_by_base, copies=copies)
    if matched is None:
        return None
    base_offset, width, index_expr = matched
    if int(width) != 2:
        return None
    evidence = evidence_by_base.get((base_offset & 0xFFFF, width))
    if evidence is None:
        return None
    indexed = _make_indexed_global_expr_8616(codegen, evidence, index_expr)
    if not isinstance(indexed, CIndexedVariable):
        return None
    record_global_declaration_spec_8616(
        codegen,
        ctype="char *",
        name=_sanitize_identifier_8616(evidence.name),
        array_len=GlobalDeclarationArrayExtent8616.UNKNOWN,
    )
    return cast(object, indexed)


@cython.ccall
def _rewrite_indexed_word_store_pairs_in_list_8616(
    statements: object,
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    store_evidence: object,
    stats: SegmentedGlobalLoadStats8616,
    runtime_context: RuntimeSegmentAccessContext8616,
) -> tuple[list[object], cython.bint]:
    """Merge adjacent indexed byte stores into word stores in one list."""
    replacement: object
    copies: dict[CopyKey8616, object] = {}
    store_facts = _indexed_word_store_facts_for_pairs_8616(evidence_by_base, store_evidence)
    rewritten: list[object] = []
    idx = 0
    local_changed = False
    while idx < len(statements):
        stmt = statements[idx]
        next_stmt = statements[idx + 1] if idx + 1 < len(statements) else None
        replacement = _match_indexed_global_word_store_pair_8616(
            stmt,
            next_stmt,
            project,
            codegen,
            evidence_by_base,
            copies,
            stats,
            runtime_context,
        )
        if replacement is not None:
            _consume_indexed_word_store_fact_for_pair_8616(
                stmt,
                next_stmt,
                project,
                codegen,
                evidence_by_base,
                copies,
                store_facts,
                runtime_context,
            )
            rewritten.append(replacement)
            _record_assignment_copy_8616(replacement, copies)
            idx += 2
            local_changed = True
            continue
        replacement = _match_indexed_global_word_store_pair_from_store_evidence_8616(
            stmt,
            next_stmt,
            project,
            codegen,
            evidence_by_base,
            copies,
            stats,
            store_facts,
            runtime_context,
        )
        if replacement is not None:
            rewritten.append(replacement)
            _record_assignment_copy_8616(replacement, copies)
            idx += 2
            local_changed = True
            continue
        if idx + 2 < len(statements):
            intervening_stmt = statements[idx + 1]
            following_stmt = statements[idx + 2]
            if _can_move_intervening_assignment_after_word_store_8616(
                intervening_stmt,
                stmt,
                following_stmt,
            ):
                replacement = _match_indexed_global_word_store_pair_8616(
                    stmt,
                    following_stmt,
                    project,
                    codegen,
                    evidence_by_base,
                    copies,
                    stats,
                    runtime_context,
                )
                if replacement is not None:
                    _consume_indexed_word_store_fact_for_pair_8616(
                        stmt,
                        following_stmt,
                        project,
                        codegen,
                        evidence_by_base,
                        copies,
                        store_facts,
                        runtime_context,
                    )
                    rewritten.append(replacement)
                    _record_assignment_copy_8616(replacement, copies)
                    rewritten.append(intervening_stmt)
                    _record_assignment_copy_8616(intervening_stmt, copies)
                    idx += 3
                    local_changed = True
                    continue
            replacement = _match_indexed_global_word_store_pair_from_store_evidence_8616(
                stmt,
                following_stmt,
                project,
                codegen,
                evidence_by_base,
                copies,
                stats,
                store_facts,
                runtime_context,
            )
            if replacement is not None:
                rewritten.append(replacement)
                _record_assignment_copy_8616(replacement, copies)
                rewritten.append(intervening_stmt)
                _record_assignment_copy_8616(intervening_stmt, copies)
                idx += 3
                local_changed = True
                continue
        rewritten.append(stmt)
        _record_assignment_copy_8616(stmt, copies)
        idx += 1
    return rewritten, local_changed


def _materialize_indexed_global_word_store_pairs_8616(
    root: object,
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    store_evidence: object,
    stats: SegmentedGlobalLoadStats8616,
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> cython.bint:
    statements_node: object
    changed = False
    runtime_context = build_runtime_segment_access_context_8616(codegen)
    if query_index is not None:
        query_index.require_root(root)
    statement_roots = list(
        query_index.statement_blocks
        if query_index is not None
        else (
            node
            for node in builtins.iter(_iter_c_statement_nodes_8616(root))
            if isinstance(node, CStatements)
        )
    )
    if isinstance(root, CStatements) and root not in statement_roots:
        statement_roots.append(root)

    for statements_node in statement_roots:
        statements = list(statements_node.statements or ())
        if not statements:
            continue
        rewritten, local_changed = _rewrite_indexed_word_store_pairs_in_list_8616(
            statements,
            project,
            codegen,
            evidence_by_base,
            store_evidence,
            stats,
            runtime_context,
        )
        if local_changed:
            changed = True
        if local_changed:
            statements_node.statements = rewritten
    return changed


def _indexed_word_store_facts_for_pairs_8616(
    evidence_by_base: object,
    store_evidence: object,
) -> object:
    fact: object
    facts: list[IndexedSegmentedGlobalStoreEvidence8616] = []
    for fact in sorted(store_evidence, key=lambda item: item.ins_addr):
        if fact.width != 2 or not _store_index_shift_matches_width_8616(fact):
            continue
        if (fact.base_offset & 0xFFFF, fact.width) not in evidence_by_base:
            continue
        facts.append(fact)
    return facts


@cython.ccall
def _consume_indexed_word_store_fact_for_pair_8616(
    low_stmt: object,
    high_stmt: object,
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    copies: object,
    store_facts: object,
    runtime_context: RuntimeSegmentAccessContext8616,
) -> None:
    matched: object
    selected: object
    matched = _match_indexed_word_store_pair_lvalues_8616(
        low_stmt,
        high_stmt,
        project,
        codegen,
        evidence_by_base,
        copies,
        runtime_context,
    )
    if matched is None:
        return
    low_base, _low_index = matched
    selected = _select_indexed_word_store_fact_for_pair_8616(low_stmt, low_base, store_facts)
    if selected is None:
        return
    fact_index, _fact = selected
    del store_facts[fact_index]


def _select_indexed_word_store_fact_for_pair_8616(
    low_stmt: object,
    low_base: cython.longlong,
    store_facts: object,
) -> object:
    """Select one word-store fact by exact instruction provenance.

    angr may traverse structured blocks in a different order than binary
    instructions. A single destination match is sufficient, but multiple
    matches require the low-byte C assignment to retain the originating
    instruction address.
    """

    candidates = tuple(
        (index, fact)
        for index, fact in builtins.iter(enumerate(store_facts))
        if operator.eq((fact.base_offset & 0xFFFF), (low_base & 0xFFFF)) and fact.width == 2
    )
    statement_ins_addr = _statement_ins_addr_8616(low_stmt)
    if isinstance(statement_ins_addr, int):
        candidates = tuple(
            candidate for candidate in iter(candidates) if operator.eq(candidate[1].ins_addr, statement_ins_addr)
        )
    if len(candidates) != 1:
        return None
    return candidates[0]


@cython.ccall
def _match_indexed_global_word_store_pair_from_store_evidence_8616(
    low_stmt: object,
    high_stmt: object,
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    copies: object,
    stats: SegmentedGlobalLoadStats8616,
    store_facts: object,
    runtime_context: RuntimeSegmentAccessContext8616,
) -> CAssignment | None:
    index_expr: object
    item: object
    lhs: object
    matched: object
    selected: object
    source_expr: object
    matched = _match_indexed_word_store_pair_lvalues_8616(
        low_stmt,
        high_stmt,
        project,
        codegen,
        evidence_by_base,
        copies,
        runtime_context,
    )
    if matched is None:
        return None
    low_base, _low_index = matched
    item = evidence_by_base.get((low_base & 0xFFFF, 2))
    if item is None:
        return None
    selected = _select_indexed_word_store_fact_for_pair_8616(low_stmt, low_base, store_facts)
    if selected is None:
        return None
    fact_index, fact = selected
    index_expr = _stack_cvar_for_offset_8616(codegen, fact.index_stack_offset)
    source_expr = _indexed_global_store_source_expr_8616(
        codegen,
        evidence_by_base,
        fact,
        stats,
    )
    if index_expr is None or source_expr is None:
        return None
    lhs = _make_indexed_global_expr_8616(codegen, item, index_expr)
    if lhs is None:
        return None
    _promote_stack_value_expr_to_width_8616(codegen, source_expr, 2)
    del store_facts[fact_index]
    stats.record_indexed(IndexedSegmentedGlobalDecision8616.MATERIALIZED)
    stats.indexed_store_materialized_count += 1
    tags = low_stmt.tags if isinstance(low_stmt, CAssignment) else None
    return CAssignment(lhs, source_expr, codegen=codegen, tags=tags)


@cython.ccall
def _match_indexed_word_store_pair_lvalues_8616(
    low_stmt: object,
    high_stmt: object,
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    copies: object,
    runtime_context: RuntimeSegmentAccessContext8616,
) -> object:
    high_match: object
    low_match: object
    if high_stmt is None or not isinstance(low_stmt, CAssignment) or not isinstance(high_stmt, CAssignment):
        return None
    high_assignment = cast(_CAssignmentBoundary8616, high_stmt)
    low_match = _match_byte_store_lvalue_8616(
        low_stmt.lhs,
        project=project,
        codegen=codegen,
        copies=copies,
        evidence_by_base=evidence_by_base,
        runtime_context=runtime_context,
    )
    high_match = _match_byte_store_lvalue_8616(
        high_assignment.lhs,
        project=project,
        codegen=codegen,
        copies=copies,
        evidence_by_base=evidence_by_base,
        runtime_context=runtime_context,
    )
    if low_match is None or high_match is None:
        return None
    low_base, low_index = low_match
    high_base, high_index = high_match
    if operator.ne(((low_base + 1) & 0xFFFF), (high_base & 0xFFFF)):
        return None
    if not _same_c_expression_8616(low_index, high_index):
        return None
    return low_base, low_index


def _materialize_indexed_global_byte_store_lvalues_8616(
    root: object,
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    store_evidence: object,
    stats: SegmentedGlobalLoadStats8616,
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> cython.bint:
    matched_lvalue: object
    replacement: object
    source: object
    statements_node: object
    stmt: object
    changed = False
    if query_index is not None:
        query_index.require_root(root)
    statement_roots = list(
        query_index.statement_blocks
        if query_index is not None
        else (
            node
            for node in builtins.iter(_iter_c_statement_nodes_8616(root))
            if isinstance(node, CStatements)
        )
    )
    if isinstance(root, CStatements) and root not in statement_roots:
        statement_roots.append(root)

    for statements_node in statement_roots:
        copies: dict[CopyKey8616, object] = {}
        for stmt in tuple(statements_node.statements or ()):
            if isinstance(stmt, CAssignment):
                matched_lvalue = _match_byte_store_lvalue_8616(stmt.lhs, copies=copies)
                replacement = _indexed_global_byte_store_lvalue_8616(
                    codegen,
                    evidence_by_base,
                    stmt.lhs,
                    copies,
                    store_evidence,
                )
                if replacement is not None and not _same_c_expression_8616(stmt.lhs, replacement):
                    stmt.lhs = replacement
                    stats.indexed_byte_store_lvalue_materialized_count += 1
                    stats.record_indexed(IndexedSegmentedGlobalDecision8616.MATERIALIZED)
                    changed = True
                if matched_lvalue is not None:
                    source = _evidenced_indexed_byte_store_source_expr_8616(
                        codegen,
                        evidence_by_base,
                        matched_lvalue[0],
                        _statement_ins_addr_8616(stmt),
                        store_evidence,
                        stats,
                    )
                    if source is not None and not _same_c_expression_8616(stmt.rhs, source):
                        stmt.rhs = source
                        stats.indexed_byte_store_source_materialized_count += 1
                        stats.record_indexed(IndexedSegmentedGlobalDecision8616.MATERIALIZED)
                        changed = True
            _record_assignment_copy_8616(stmt, copies)
    return changed


@cython.ccall
def _indexed_store_facts_by_ins_addr_8616(
    store_evidence: object,
    evidence_by_base: object,
) -> object:
    """Group width-proven indexed store facts by instruction address."""
    fact: object
    facts_by_ins_addr: dict[cython.longlong, list[IndexedSegmentedGlobalStoreEvidence8616]] = {}
    for fact in store_evidence:
        if (fact.base_offset & 0xFFFF, fact.width) not in evidence_by_base:
            continue
        if fact.width not in {1, 2} or not 0 <= fact.index_shift <= 4:
            continue
        facts_by_ins_addr.setdefault(fact.ins_addr, []).append(fact)
    return facts_by_ins_addr


@cython.ccall
def _indexed_store_assignments_by_ins_addr_8616(
    assignment_nodes: Iterable[CAssignment],
    facts_by_ins_addr: object,
    evidence_by_base: object,
) -> object:
    """Index eligible segmented-store assignments by decoded instruction."""
    node: object
    assignments_by_ins_addr: dict[cython.longlong, list[CAssignment]] = {}
    for node in assignment_nodes:
        ins_addr = _statement_ins_addr_8616(node)
        if ins_addr not in facts_by_ins_addr:
            continue
        if not _is_segmented_memory_store_lvalue_8616(node.lhs):
            continue
        if isinstance(node.lhs, CIndexedVariable):
            continue
        if _match_byte_store_lvalue_8616(
            node.lhs,
            evidence_by_base=evidence_by_base,
        ) is not None:
            continue
        assignments_by_ins_addr.setdefault(ins_addr, []).append(node)
    return assignments_by_ins_addr


@cython.ccall
def _materialize_one_instruction_store_8616(
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    fact: IndexedSegmentedGlobalStoreEvidence8616,
    assignment: CAssignment,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Materialize one evidence-backed store assignment; returns changed."""
    replacement_lhs: object
    replacement_rhs: object

    replacement_lhs = _indexed_global_store_lvalue_from_instruction_evidence_8616(
        codegen,
        evidence_by_base,
        fact,
    )
    if replacement_lhs is None:
        return False
    stats.indexed_store_instruction_classified_count += 1
    replacement_rhs = None
    if _indexed_global_store_fact_has_source_8616(fact):
        replacement_rhs = _indexed_global_store_source_expr_8616(
            codegen,
            evidence_by_base,
            fact,
            stats,
        )
        if replacement_rhs is None:
            stats.indexed_store_instruction_failure_count += 1
            stats.failure_count += 1
            return False
    lhs_changed = not _same_instruction_store_lvalue_8616(
        assignment.lhs,
        replacement_lhs,
    )
    rhs_changed = replacement_rhs is not None and not _same_c_expression_8616(
        assignment.rhs,
        replacement_rhs,
    )
    if lhs_changed:
        assignment.lhs = replacement_lhs
    if rhs_changed:
        assignment.rhs = replacement_rhs
    stats.indexed_store_instruction_materialized_count += 1
    stats.record_indexed(IndexedSegmentedGlobalDecision8616.MATERIALIZED)
    if lhs_changed or rhs_changed:
        stats.indexed_store_lvalue_materialized_count += 1
        return True
    return False


def _materialize_indexed_global_store_assignments_from_instruction_evidence_8616(
    root: object,
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    store_evidence: object,
    stats: SegmentedGlobalLoadStats8616,
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> cython.bint:
    """Materialize raw store assignments joined to one exact decoded instruction.

    This handles late angr ASTs whose address is still a carrier chain around a
    segmented pointer helper. Recognizable indexed lvalues remain owned by the
    existing shape-based consumers. Ambiguous instruction joins are refused.
    """
    assignments: object
    facts: object
    ins_addr: object

    facts_by_ins_addr = _indexed_store_facts_by_ins_addr_8616(store_evidence, evidence_by_base)
    if not facts_by_ins_addr:
        return False

    if query_index is not None:
        query_index.require_root(root)
    assignment_nodes = (
        query_index.assignments
        if query_index is not None
        else (
            node
            for node in builtins.iter(_iter_c_nodes_deep_8616(root))
            if isinstance(node, CAssignment)
        )
    )
    assignments_by_ins_addr = _indexed_store_assignments_by_ins_addr_8616(
        assignment_nodes, facts_by_ins_addr, evidence_by_base
    )

    changed = False
    for ins_addr, facts in facts_by_ins_addr.items():
        assignments = assignments_by_ins_addr.get(ins_addr, ())
        if not assignments:
            continue
        if len(facts) != 1 or len(assignments) != 1:
            stats.indexed_store_instruction_failure_count += 1
            stats.record_indexed(
                IndexedSegmentedGlobalDecision8616.REFUSED_SHAPE_MISMATCH
            )
            continue
        if _materialize_one_instruction_store_8616(
            codegen, evidence_by_base, facts[0], assignments[0], stats
        ):
            changed = True
    return changed


@cython.ccall
def _same_instruction_store_lvalue_8616(
    lhs: object,
    rhs: object,
) -> cython.bint:
    """Compare instruction-backed store lvalues including typed struct fields."""

    if isinstance(lhs, CVariableField) and isinstance(rhs, CVariableField):
        return bool(
            operator.eq(lhs.field.field, rhs.field.field)
            and _same_c_expression_8616(lhs.variable, rhs.variable)
        )
    return bool(_same_c_expression_8616(lhs, rhs))


@cython.ccall
def _is_segmented_memory_store_lvalue_8616(node: object) -> cython.bint:
    """Return whether a C expression is an explicit segmented-memory lvalue."""

    if isinstance(node, (CIndexedVariable, CVariableField)):
        return True
    if isinstance(node, CUnaryOp):
        return bool(node.op == "Dereference")
    if not isinstance(node, CFunctionCall):
        return False
    return (
        memory_pointer_helper_8616(node) is not None
        or _segment_load_helper_8616(node) is not None
    )


@cython.ccall
def _indexed_global_store_lvalue_from_instruction_evidence_8616(
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    fact: IndexedSegmentedGlobalStoreEvidence8616,
) -> object | None:
    """Build one indexed global lvalue from exact destination and index facts."""
    index_expr: object
    item: object
    materialized: object

    item = evidence_by_base.get((fact.base_offset & 0xFFFF, fact.width))
    index_expr = _stack_cvar_for_offset_8616(
        codegen,
        fact.index_stack_offset,
    )
    if item is None or index_expr is None:
        return None
    stride = 1 << fact.index_shift
    materialized = _make_indexed_global_value_from_stride_evidence_8616(
        codegen,
        evidence_by_base,
        fact.base_offset,
        stride,
        index_expr,
        fact.width,
    )
    if materialized is not None:
        return materialized
    if operator.eq(stride, fact.width):
        return _make_indexed_global_value_expr_8616(
            codegen,
            item,
            index_expr,
            evidence_by_base,
        )
    scaled_index: object = CBinaryOp(
        "Shl",
        index_expr,
        CConstant(
            fact.index_shift,
            SimTypeShort(False),
            codegen=codegen,
        ),
        codegen=codegen,
    )
    return _make_indexed_global_value_expr_8616(
        codegen,
        item,
        scaled_index,
        evidence_by_base,
    )


@cython.ccall
def _indexed_global_store_fact_has_source_8616(
    fact: IndexedSegmentedGlobalStoreEvidence8616,
) -> cython.bint:
    """Return whether a decoded store fact proves its source expression."""

    return (
        isinstance(fact.source_stack_offset, int)
        or fact.source_signed_remainder is not None
        or (
            isinstance(fact.source_base_offset, int)
            and isinstance(fact.source_width, int)
            and isinstance(fact.source_index_stack_offset, int)
            and isinstance(fact.source_index_shift, int)
        )
    )


def _evidenced_indexed_byte_store_source_expr_8616(
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    base_offset: cython.longlong,
    statement_ins_addr: int | None,
    store_evidence: object,
    stats: SegmentedGlobalLoadStats8616,
) -> object | None:
    """Recover one byte-store source from one exact decoded instruction fact."""
    if not isinstance(statement_ins_addr, int):
        return None
    candidates = tuple(
        fact
        for fact in iter(store_evidence)
        if operator.eq(fact.ins_addr, statement_ins_addr)
        and operator.eq((fact.base_offset & 0xFFFF), (base_offset & 0xFFFF))
        and fact.width == 1
        and fact.index_shift == 1
        and (
            (isinstance(fact.source_stack_offset, int) and fact.source_stack_width == 1)
            or fact.source_signed_remainder is not None
        )
    )
    if len(candidates) != 1:
        return None
    return _indexed_global_store_source_expr_8616(
        codegen,
        evidence_by_base,
        candidates[0],
        stats,
    )


@cython.ccall
def _indexed_global_byte_store_lvalue_8616(
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    lhs: object,
    copies: object,
    store_evidence: object,
) -> object | None:
    address_expr: object
    evidenced_index_expr: object
    helper_name: object
    matched: object
    matched = _match_byte_store_lvalue_8616(lhs, copies=copies)
    if matched is None:
        return None
    base_offset, index_expr = matched
    evidenced_index_expr = _evidenced_byte_store_index_expr_8616(
        codegen,
        base_offset,
        store_evidence,
    )
    if evidenced_index_expr is not None:
        index_expr = evidenced_index_expr
    address_expr = _make_indexed_global_address_from_stride_evidence_8616(
        codegen,
        evidence_by_base,
        base_offset,
        2,
        index_expr,
    )
    if address_expr is None:
        return None
    helper_name = _memory_pointer_helper_name_for_width_8616(1)
    if helper_name is None:
        return None
    return cast(object, CFunctionCall(helper_name, None, [address_expr], codegen=codegen))


@cython.ccall
def _evidenced_byte_store_index_expr_8616(
    codegen: CodegenBoundary8616,
    base_offset: cython.longlong,
    store_evidence: object,
) -> object | None:
    """Recover a byte-store index only from one unambiguous decoded stack identity."""

    stack_offsets = {
        fact.index_stack_offset
        for fact in iter(store_evidence)
        if operator.eq((fact.base_offset & 0xFFFF), (base_offset & 0xFFFF))
        and fact.width == 1
        and fact.index_shift == 1
    }
    if len(stack_offsets) != 1:
        return None
    return _stack_cvar_for_offset_8616(codegen, stack_offsets.pop())


@cython.ccall
def _can_move_intervening_assignment_after_word_store_8616(
    intervening_stmt: object,
    low_stmt: object,
    high_stmt: object,
) -> cython.bint:
    high_assignment: object
    lhs_key: object
    low_assignment: object
    node: object
    if not isinstance(intervening_stmt, CAssignment):
        return False
    lhs = intervening_stmt.lhs
    rhs = intervening_stmt.rhs
    if not isinstance(lhs, CVariable):
        return False
    if _rhs_has_obvious_side_effect_8616(rhs):
        return False
    lhs_key = _cvariable_key_8616(lhs)
    if lhs_key is None:
        return False
    low_assignment = _assignment_statement_8616(low_stmt)
    high_assignment = _assignment_statement_8616(high_stmt)
    if low_assignment is None or high_assignment is None:
        return False
    for node in (
        low_assignment.lhs,
        low_assignment.rhs,
        high_assignment.lhs,
        high_assignment.rhs,
    ):
        if _expr_contains_cvariable_key_8616(node, lhs_key):
            return False
    return True


def _expr_contains_cvariable_key_8616(node: object, key: object) -> cython.bint:
    if operator.eq(_cvariable_key_8616(node), key):
        return True
    return any(child is not node and operator.eq(_cvariable_key_8616(child), key) for child in builtins.iter(_iter_c_nodes_deep_8616(node)))


@cython.ccall
def _expr_contains_stack_offset_8616(node: object, offset: cython.longlong) -> cython.bint:
    child: object
    if isinstance(node, CVariable):
        variable = node.variable
        if isinstance(variable, SimStackVariable) and operator.eq(variable.offset, offset):
            return True
    for child in _iter_c_nodes_deep_8616(node):
        if isinstance(child, CVariable):
            variable = child.variable
            if isinstance(variable, SimStackVariable) and operator.eq(variable.offset, offset):
                return True
    return False


def _statement_store_candidates_8616(
    stmt: CAssignment,
    indexed_candidates: object,
) -> object:
    """Narrow name candidates to those tagged with this statement's insn."""
    statement_ins_addr = _statement_ins_addr_8616(stmt)
    if isinstance(statement_ins_addr, int):
        return tuple(
            candidate
            for candidate in iter(indexed_candidates)
            if operator.eq(candidate[1][1].ins_addr, statement_ins_addr)
        )
    if len(indexed_candidates) == 1:
        return indexed_candidates
    return ()


@cython.ccall
def _apply_word_store_lvalue_candidate_8616(
    stmt: CAssignment,
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    item: IndexedSegmentedGlobalEvidence8616,
    fact: IndexedSegmentedGlobalStoreEvidence8616,
    lhs_name: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Apply one proven word-store candidate to the assignment."""
    index_expr: object
    replacement: object
    source_replacement: object
    lhs = stmt.lhs
    lhs_index = lhs.index
    source_replacement = _indexed_global_store_source_expr_8616(
        codegen,
        evidence_by_base,
        fact,
        stats,
    )
    if source_replacement is None:
        source_replacement = _materialize_indexed_global_expr_node_8616(
            None,
            codegen,
            stmt.rhs,
            evidence_by_base,
            stats=stats,
        )
    if _same_indexed_global_storage_expr_8616(stmt.rhs, source_replacement):
        source_replacement = None
    lhs_already_matches = _expr_contains_stack_offset_8616(lhs_index, fact.index_stack_offset)
    _debug_indexed_store_lvalue_candidate_8616(
        lhs,
        stmt.rhs,
        lhs_name=lhs_name,
        lhs_already_matches=lhs_already_matches,
        source_replacement=source_replacement,
        fact=fact,
    )
    index_expr = _stack_cvar_for_offset_8616(codegen, fact.index_stack_offset)
    if index_expr is None:
        return False
    replacement = _make_indexed_global_value_expr_8616(
        codegen,
        item,
        index_expr,
        evidence_by_base,
    )
    if (
        isinstance(replacement, CIndexedVariable)
        and _same_c_expression_8616(lhs, replacement)
        and operator.eq(lhs.type, replacement.type)
        and lhs_already_matches
    ):
        replacement = None
    if replacement is None and source_replacement is None:
        return False
    if replacement is not None:
        stmt.lhs = replacement
    if source_replacement is not None and not _same_c_expression_8616(stmt.rhs, source_replacement):
        stmt.rhs = source_replacement
    return True


@cython.ccall
def _word_store_facts_by_name_8616(
    store_evidence: object,
    evidence_by_base: object,
) -> object:
    """Group shift-proven word store facts by sanitized symbol name."""
    item: object
    fact: object
    facts_by_name: dict[
        str, list[tuple[IndexedSegmentedGlobalEvidence8616, IndexedSegmentedGlobalStoreEvidence8616]]
    ] = {}
    for fact in store_evidence:
        if not _store_index_shift_matches_width_8616(fact):
            continue
        item = evidence_by_base.get((fact.base_offset & 0xFFFF, fact.width))
        if item is None:
            continue
        facts_by_name.setdefault(_sanitize_identifier_8616(item.name), []).append((item, fact))
    return facts_by_name


def _materialize_indexed_global_word_store_lvalues_8616(
    root: object,
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    store_evidence: object,
    stats: SegmentedGlobalLoadStats8616,
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> cython.bint:
    candidates: object
    candidate_index: object
    fact: object
    item: object
    stmt: object
    if not store_evidence:
        return False
    facts_by_name = _word_store_facts_by_name_8616(store_evidence, evidence_by_base)
    if not facts_by_name:
        return False

    if query_index is not None:
        query_index.require_root(root)
    changed = False
    assignments = (
        query_index.assignments
        if query_index is not None
        else (
            node
            for node in builtins.iter(_iter_c_nodes_deep_8616(root))
            if isinstance(node, CAssignment)
        )
    )
    for stmt in assignments:
        lhs = stmt.lhs
        if not isinstance(lhs, CIndexedVariable):
            continue
        lhs_name = _indexed_global_name_8616(lhs)
        candidates = facts_by_name.get(lhs_name or "")
        if not candidates:
            continue
        indexed_candidates = tuple(enumerate(candidates))
        statement_candidates = _statement_store_candidates_8616(stmt, indexed_candidates)
        if len(statement_candidates) != 1:
            stats.record_indexed(
                IndexedSegmentedGlobalDecision8616.REFUSED_SHAPE_MISMATCH
            )
            continue
        for candidate_index, (item, fact) in statement_candidates:
            if not _apply_word_store_lvalue_candidate_8616(
                stmt, codegen, evidence_by_base, item, fact, lhs_name, stats
            ):
                continue
            del candidates[candidate_index]
            stats.record_indexed(IndexedSegmentedGlobalDecision8616.MATERIALIZED)
            stats.indexed_store_lvalue_materialized_count += 1
            changed = True
            break
    return changed


@cython.ccall
def _same_indexed_global_storage_expr_8616(lhs: object, rhs: object) -> cython.bint:
    """Compare indexed globals without depending on mutable stack presentation width."""

    if not isinstance(lhs, CIndexedVariable) or not isinstance(rhs, CIndexedVariable):
        return False
    lhs_base = lhs.variable
    rhs_base = rhs.variable
    if not isinstance(lhs_base, CVariable) or not isinstance(rhs_base, CVariable):
        return False
    lhs_memory = lhs_base.variable
    rhs_memory = rhs_base.variable
    if not isinstance(lhs_memory, SimMemoryVariable) or not isinstance(rhs_memory, SimMemoryVariable):
        return False
    if operator.ne(lhs_memory.addr, rhs_memory.addr) or operator.ne(lhs_memory.size, rhs_memory.size):
        return False
    return _same_index_storage_expr_8616(lhs.index, rhs.index)


@cython.ccall
def _same_index_storage_expr_8616(lhs: object, rhs: object) -> cython.bint:
    """Compare an indexed-address expression by exact stack storage identity."""

    if isinstance(lhs, CVariable) and isinstance(rhs, CVariable):
        lhs_variable = lhs.variable
        rhs_variable = rhs.variable
        if isinstance(lhs_variable, SimStackVariable) and isinstance(rhs_variable, SimStackVariable):
            return bool(
                operator.eq(lhs_variable.offset, rhs_variable.offset)
                and operator.eq(lhs_variable.base, rhs_variable.base)
                and operator.eq(lhs_variable.region, rhs_variable.region)
            )
    if isinstance(lhs, CTypeCast) and isinstance(rhs, CTypeCast):
        return _same_index_storage_expr_8616(lhs.expr, rhs.expr)
    if isinstance(lhs, CBinaryOp) and isinstance(rhs, CBinaryOp):
        return bool(
            operator.eq(lhs.op, rhs.op)
            and _same_index_storage_expr_8616(lhs.lhs, rhs.lhs)
            and _same_index_storage_expr_8616(lhs.rhs, rhs.rhs)
        )
    return bool(_same_c_expression_8616(lhs, rhs))


@cython.ccall
def _indexed_store_source_pairs_8616(
    store_evidence: object,
    evidence_by_base: object,
) -> object:
    """Index proven source->dest name pairs by source storage key."""
    dest_item: object
    source_item: object
    fact: object
    pairs_by_source_key: dict[tuple[cython.longlong, cython.longlong], list[tuple[str, str]]] = {}
    for fact in store_evidence:
        if (
            not isinstance(fact.source_base_offset, int)
            or not isinstance(fact.source_width, int)
            or not isinstance(fact.base_offset, int)
            or not isinstance(fact.width, int)
        ):
            continue
        source_key = (fact.source_base_offset & 0xFFFF, fact.source_width)
        dest_item = evidence_by_base.get((fact.base_offset & 0xFFFF, fact.width))
        source_item = evidence_by_base.get(source_key)
        if dest_item is None or source_item is None:
            continue
        pairs_by_source_key.setdefault(source_key, []).append(
            (_sanitize_identifier_8616(dest_item.name), _sanitize_identifier_8616(source_item.name))
        )
    return pairs_by_source_key


@cython.ccall
def _drop_indexed_store_source_carriers_8616(
    statements: object,
    evidence_by_base: object,
    pairs_by_source_key: object,
    stats: SegmentedGlobalLoadStats8616,
) -> tuple[list[object], cython.bint]:
    """Drop reads whose carrier is fully consumed by a following store."""
    assignment: object
    read_key: object
    rewritten: list[object] = []
    idx = 0
    local_changed = False
    while idx < len(statements):
        stmt = statements[idx]
        next_stmt = statements[idx + 1] if idx + 1 < len(statements) else None
        read_key = _standalone_indexed_memory_read_key_8616(stmt, evidence_by_base)
        assignment = _assignment_statement_8616(next_stmt)
        if (
            read_key is not None
            and assignment is not None
            and _assignment_matches_indexed_store_source_pair_8616(
                assignment,
                pairs_by_source_key.get(read_key, ()),
            )
        ):
            stats.indexed_store_source_carrier_removed_count += 1
            local_changed = True
            idx += 1
            continue
        rewritten.append(stmt)
        idx += 1
    return rewritten, local_changed


def _remove_indexed_global_store_source_carriers_8616(
    root: object,
    evidence_by_base: object,
    store_evidence: object,
    stats: SegmentedGlobalLoadStats8616,
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> cython.bint:
    statements_node: object
    pairs_by_source_key = _indexed_store_source_pairs_8616(store_evidence, evidence_by_base)
    if not pairs_by_source_key:
        return False

    if query_index is not None:
        query_index.require_root(root)
    changed = False
    statement_roots = list(
        query_index.statement_blocks
        if query_index is not None
        else (
            node
            for node in builtins.iter(_iter_c_nodes_deep_8616(root))
            if isinstance(node, CStatements)
        )
    )
    if isinstance(root, CStatements) and root not in statement_roots:
        statement_roots.append(root)
    for statements_node in statement_roots:
        statements = list(statements_node.statements or ())
        if len(statements) < 2:
            continue
        rewritten, local_changed = _drop_indexed_store_source_carriers_8616(
            statements, evidence_by_base, pairs_by_source_key, stats
        )
        if local_changed:
            statements_node.statements = rewritten
            changed = True
    return changed


@cython.ccall
def _standalone_indexed_memory_read_key_8616(
    stmt: object,
    evidence_by_base: object,
) -> object:
    indexed_key: object
    matched: object
    memory_helper: object
    stride_matched: object
    expr = stmt.expr if isinstance(stmt, CExpressionStatement) else stmt
    indexed_key = _indexed_global_read_key_from_indexed_var_8616(expr, evidence_by_base)
    if indexed_key is not None:
        return indexed_key
    if not isinstance(expr, CFunctionCall):
        return None
    memory_helper = memory_pointer_helper_8616(expr)
    if memory_helper is None:
        return None
    args = tuple(expr.args or ())
    if len(args) != 1:
        return None
    matched = _match_indexed_pointer_expr_8616(args[0], memory_helper.width)
    if matched is None:
        stride_matched = _match_indexed_pointer_expr_with_stride_8616(args[0])
        if stride_matched is None:
            return None
        base_offset, stride, _index_expr = stride_matched
        if operator.ne(stride, memory_helper.width):
            return None
    else:
        base_offset, _index_expr = matched
    key = (base_offset & 0xFFFF, memory_helper.width)
    return key if key in evidence_by_base else None


@cython.ccall
def _indexed_global_read_key_from_indexed_var_8616(
    node: object,
    evidence_by_base: object,
) -> object:
    if not isinstance(node, CIndexedVariable):
        return None
    base = node.variable
    if not isinstance(base, CVariable):
        return None
    variable = base.variable
    if not isinstance(variable, SimMemoryVariable):
        return None
    base_addr = variable.addr
    width = variable.size
    if not isinstance(base_addr, int) or not isinstance(width, int):
        return None
    key = (base_addr & 0xFFFF, width)
    return key if key in evidence_by_base else None


def _assignment_matches_indexed_store_source_pair_8616(
    assignment: CAssignment,
    pairs: Iterable[tuple[str, str]],
) -> cython.bint:
    lhs_name: object
    rhs_name: object
    lhs_name = _indexed_global_name_8616(assignment.lhs)
    rhs_name = _indexed_global_name_8616(assignment.rhs)
    if lhs_name is None or rhs_name is None:
        return False
    return any(operator.eq(lhs_name, dest_name) and operator.eq(rhs_name, source_name) for dest_name, source_name in iter(pairs))


@cython.ccall
def _indexed_global_store_source_expr_8616(
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    fact: IndexedSegmentedGlobalStoreEvidence8616,
    stats: SegmentedGlobalLoadStats8616,
) -> object | None:
    source: object
    if isinstance(fact.source_stack_offset, int) and isinstance(fact.source_stack_width, int):
        if operator.ne(fact.source_stack_width, fact.width):
            return None
        source = _stack_cvar_for_offset_8616(codegen, fact.source_stack_offset)
        if source is not None:
            _promote_stack_value_expr_to_width_8616(codegen, source, fact.source_stack_width)
        return source
    if fact.source_signed_remainder is not None:
        return _store_source_signed_remainder_expr_8616(
            codegen, fact.source_signed_remainder
        )
    if (
        not isinstance(fact.source_base_offset, int)
        or not isinstance(fact.source_width, int)
        or not isinstance(fact.source_index_stack_offset, int)
        or not isinstance(fact.source_index_shift, int)
    ):
        return None
    if not _store_index_shift_matches_width_8616(
        IndexedSegmentedGlobalStoreEvidence8616(
            base_offset=fact.source_base_offset,
            width=fact.source_width,
            index_stack_offset=fact.source_index_stack_offset,
            index_shift=fact.source_index_shift,
            ins_addr=fact.ins_addr,
        )
    ):
        return None
    return _indexed_store_affine_source_expr_8616(
        codegen, evidence_by_base, fact, stats
    )


@cython.ccall
def _store_source_signed_remainder_expr_8616(
    codegen: CodegenBoundary8616,
    remainder: SignedRemainderStackSource8616,
) -> object | None:
    """Build the Mod(+/-adjust) source expression for a signed remainder."""
    dividend: object
    divisor: object
    dividend = _stack_cvar_for_offset_8616(codegen, remainder.dividend_stack_offset)
    divisor = _stack_cvar_for_offset_8616(codegen, remainder.divisor_stack_offset)
    if dividend is None or divisor is None or remainder.width != 2:
        return None
    signed_type = SimTypeShort(True)
    storage_type = SimTypeShort(False)
    remainder_source_expr: object = CBinaryOp(
        "Mod",
        CSemanticCast8616(storage_type, signed_type, dividend, codegen=codegen),
        CSemanticCast8616(storage_type, signed_type, divisor, codegen=codegen),
        codegen=codegen,
    )
    if remainder.post_adjust:
        remainder_source_expr = CBinaryOp(
            "Add" if remainder.post_adjust > 0 else "Sub",
            remainder_source_expr,
            CConstant(abs(remainder.post_adjust), signed_type, codegen=codegen),
            codegen=codegen,
        )
    return remainder_source_expr


@cython.ccall
def _indexed_store_affine_source_expr_8616(
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    fact: IndexedSegmentedGlobalStoreEvidence8616,
    stats: SegmentedGlobalLoadStats8616,
) -> object | None:
    """Build the indexed-global source expression for a proven affine store."""
    index_expr: object
    item: object
    source_expr: object
    item = _sidecar_free_affine_store_source_evidence_8616(
        evidence_by_base,
        fact,
    )
    affine_source = item is not None
    if item is None:
        if fact.source_base_offset is None or fact.source_width is None:
            return None
        item = evidence_by_base.get(
            (fact.source_base_offset & 0xFFFF, fact.source_width)
        )
    if item is None:
        return None
    if affine_source:
        stats.indexed_store_affine_source_classified_count += 1
    if fact.source_index_stack_offset is None:
        return None
    index_expr = _stack_cvar_for_offset_8616(codegen, fact.source_index_stack_offset)
    if index_expr is None:
        if affine_source:
            stats.indexed_store_affine_source_failure_count += 1
            stats.failure_count += 1
        return None
    source_expr = _make_indexed_global_value_expr_8616(
        codegen,
        item,
        index_expr,
        evidence_by_base,
    )
    if affine_source:
        if source_expr is None:
            stats.indexed_store_affine_source_failure_count += 1
            stats.failure_count += 1
        else:
            stats.indexed_store_affine_source_materialized_count += 1
    return source_expr


@cython.ccall
def _affine_store_source_facts_match_8616(fact: IndexedSegmentedGlobalStoreEvidence8616) -> cython.bint:
    """Return whether a store fact carries one aligned affine source."""

    return bool(
        isinstance(fact.source_base_offset, int)
        and isinstance(fact.source_width, int)
        and isinstance(fact.source_index_stack_offset, int)
        and isinstance(fact.source_index_shift, int)
        and operator.eq(fact.source_width, fact.width)
        and operator.eq(fact.source_index_stack_offset, fact.index_stack_offset)
        and operator.eq(fact.source_index_shift, fact.index_shift)
        and fact.width > 0
    )


@cython.ccall
def _sidecar_free_affine_store_source_evidence_8616(
    evidence_by_base: object,
    fact: IndexedSegmentedGlobalStoreEvidence8616,
) -> IndexedSegmentedGlobalEvidence8616 | None:
    """Select the exact sidecar-free source identity for one affine store.

    A store of ``source_base + stride * i`` into
    ``destination_base + stride * i`` proves both binary addresses. Canonicalize
    only an immediately adjacent element through the destination array. Larger
    separations keep the source base as its own deterministic global identity
    instead of merging distinct storage objects.
    """
    destination: object
    source: object

    if not _affine_store_source_facts_match_8616(fact):
        return None
    if fact.source_base_offset is None or fact.source_width is None:
        return None
    destination = evidence_by_base.get(
        (fact.base_offset & 0xFFFF, fact.width)
    )
    source = evidence_by_base.get(
        (fact.source_base_offset & 0xFFFF, fact.source_width)
    )
    if (
        destination is None
        or source is None
        or not _is_sidecar_free_indexed_identity_8616(destination)
        or not _is_sidecar_free_indexed_identity_8616(source)
    ):
        return None
    relative_disp = int(fact.source_base_offset) - int(fact.base_offset)
    if operator.ne(abs(relative_disp), fact.width):
        return source
    return IndexedSegmentedGlobalEvidence8616(
        base_offset=fact.source_base_offset & 0xFFFF,
        name=destination.name,
        relative_disp=relative_disp,
        width=fact.source_width,
    )


@cython.ccall
def _is_sidecar_free_indexed_identity_8616(
    evidence: IndexedSegmentedGlobalEvidence8616,
) -> cython.bint:
    """Return whether evidence carries only its deterministic binary identity."""

    normalized_base = evidence.base_offset & 0xFFFF
    return bool(
        evidence.relative_disp == 0
        and evidence.name == f"g_{normalized_base:04X}"
    )


@cython.ccall
def _store_index_shift_matches_width_8616(fact: IndexedSegmentedGlobalStoreEvidence8616) -> cython.bint:
    if fact.width == 1:
        return fact.index_shift == 0
    if fact.width == 2:
        return fact.index_shift == 1
    return False


@cython.ccall
def _indexed_global_name_8616(node: object) -> object:
    if not isinstance(node, CIndexedVariable):
        return None
    base = node.variable
    if isinstance(base, CVariable):
        name = base.name
        if isinstance(name, str) and name:
            return _sanitize_identifier_8616(name)
        variable = base.variable
        name = variable.name
        if isinstance(name, str) and name:
            return _sanitize_identifier_8616(name)
    return None


@cython.ccall
def _stack_cvar_for_offset_8616(codegen: CodegenBoundary8616, offset: cython.longlong) -> CVariable | None:
    """Find a stack C variable across a dynamic boundary: angr codegen CFunction indexes."""
    cfunc: object
    candidate: object
    node: object
    root: object

    cfunc = _codegen_cfunc_optional_8616(codegen)
    variables_in_use = getattr(cfunc, "variables_in_use", {}) if cfunc is not None else {}
    if isinstance(variables_in_use, dict):
        for candidate in variables_in_use.values():
            if isinstance(candidate, CVariable) and operator.eq(_cvar_stack_offset_8616(codegen, candidate), offset):
                return candidate
    roots = _cfunc_roots_8616(cfunc)
    for root in roots:
        for node in _iter_c_nodes_deep_8616(root):
            if isinstance(node, CVariable) and operator.eq(_cvar_stack_offset_8616(codegen, node), offset):
                return node
    return None


@cython.ccall
def _cvar_stack_offset_8616(codegen: object, node: object) -> int | None:
    """Return a stack C variable's canonical machine-BP offset."""
    if not isinstance(node, CVariable):
        return None
    variable = node.variable
    if not isinstance(variable, SimStackVariable):
        return None
    offset = machine_bp_offset_for_stack_variable_8616(codegen, variable)
    return offset if isinstance(offset, int) else None


def _match_indexed_global_word_store_pair_8616(
    low_stmt: object,
    high_stmt: object,
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    copies: object,
    stats: SegmentedGlobalLoadStats8616,
    runtime_context: RuntimeSegmentAccessContext8616,
) -> CAssignment | None:
    high_match: object
    item: object
    lhs: object
    low_match: object
    rhs: object
    word_source: object
    if high_stmt is None or not isinstance(low_stmt, CAssignment) or not isinstance(high_stmt, CAssignment):
        _debug_indexed_store_refusal_8616("not_assignment_pair", low_stmt, high_stmt)
        return None
    high_assignment = cast(_CAssignmentBoundary8616, high_stmt)
    low_match = _match_byte_store_lvalue_8616(
        low_stmt.lhs,
        project=project,
        codegen=codegen,
        copies=copies,
        evidence_by_base=evidence_by_base,
        runtime_context=runtime_context,
    )
    high_match = _match_byte_store_lvalue_8616(
        high_assignment.lhs,
        project=project,
        codegen=codegen,
        copies=copies,
        evidence_by_base=evidence_by_base,
        runtime_context=runtime_context,
    )
    if low_match is None or high_match is None:
        _debug_indexed_store_refusal_8616(
            "lvalue_shape",
            low_stmt,
            high_stmt,
            high_lvalue=_debug_lvalue_8616(high_assignment.lhs),
            high_lvalue_rendered=_debug_c_repr_8616(high_assignment.lhs),
            high_rhs=_debug_source_8616(high_assignment.rhs),
            low_lvalue=_debug_lvalue_8616(low_stmt.lhs),
            low_lvalue_rendered=_debug_c_repr_8616(low_stmt.lhs),
            low_rhs=_debug_source_8616(low_stmt.rhs),
        )
        return None
    low_base, low_index = low_match
    high_base, high_index = high_match
    if operator.ne(((low_base + 1) & 0xFFFF), (high_base & 0xFFFF)):
        _debug_indexed_store_refusal_8616(
            "non_adjacent_bytes", low_stmt, high_stmt, low_base=low_base, high_base=high_base
        )
        return None
    if not _same_c_expression_8616(low_index, high_index):
        _debug_indexed_store_refusal_8616("index_mismatch", low_stmt, high_stmt, low_base=low_base, high_base=high_base)
        return None
    item = evidence_by_base.get((low_base & 0xFFFF, 2))
    if item is None:
        _debug_indexed_store_refusal_8616(
            "no_word_evidence", low_stmt, high_stmt, low_base=low_base, high_base=high_base
        )
        return None
    word_source = _word_source_for_byte_pair_store_8616(high_assignment.rhs, low_stmt.rhs, copies)
    if word_source is None:
        _debug_indexed_store_refusal_8616(
            "high_source_mismatch",
            low_stmt,
            high_stmt,
            low_base=low_base,
            high_base=high_base,
            high_key=_high_byte_source_key_8616(high_assignment.rhs),
            low_key=_cvariable_key_8616(low_stmt.rhs),
            resolved_high=_debug_resolved_source_8616(high_assignment.rhs, copies),
            resolved_low=_debug_source_8616(low_stmt.rhs),
            copy_keys=",".join(str(key) for key in builtins.iter(sorted(copies, key=str))),
        )
        return None
    lhs = _make_indexed_global_expr_8616(codegen, item, low_index)
    if lhs is None:
        return None
    rhs = _materialize_indexed_global_expr_node_8616(
        project,
        codegen,
        word_source,
        evidence_by_base,
        copies=copies,
        stats=stats,
    )
    if rhs is None:
        rhs = word_source
    _promote_stack_value_expr_to_width_8616(codegen, rhs, 2)
    stats.record_indexed(IndexedSegmentedGlobalDecision8616.MATERIALIZED)
    stats.indexed_store_materialized_count += 1
    return CAssignment(lhs, rhs, codegen=codegen, tags=low_stmt.tags)


def _debug_indexed_store_refusal_8616(reason: object, low_stmt: object, high_stmt: object, **fields: object) -> None:
    if not os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"):
        return
    extras = " ".join(f"{key}={value}" for key, value in builtins.iter(sorted(tuple(fields.items()))))
    log.warning(
        "[seg-global-store] refused reason=%s %s low=%s high=%s",
        reason,
        extras,
        type(low_stmt).__name__ if low_stmt is not None else "None",
        type(high_stmt).__name__ if high_stmt is not None else "None",
    )


def _debug_direct_store_refusal_8616(reason: object, low_stmt: object, high_stmt: object, **fields: object) -> None:
    if not os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"):
        return
    extras = " ".join(f"{key}={value}" for key, value in builtins.iter(sorted(tuple(fields.items()))))
    log.warning(
        "[seg-global-direct-store] refused reason=%s %s low=%s high=%s",
        reason,
        extras,
        type(low_stmt).__name__ if low_stmt is not None else "None",
        type(high_stmt).__name__ if high_stmt is not None else "None",
    )


@cython.ccall
def _debug_lvalue_8616(node: object) -> object:
    """Render lvalue diagnostics from a dynamic boundary: angr codegen call metadata."""
    identity: object

    identity = _direct_global_lvalue_identity_8616(node)
    if identity is not None:
        addr, width = identity
        return f"{type(node).__name__}:addr={addr:#x}:width={width}"
    if isinstance(node, CVariable):
        variable = node.variable
        name = variable.name
        return f"CVariable:{type(variable).__name__}:name={name}"
    if isinstance(node, CFunctionCall):
        callee = node.callee_target or getattr(node.callee_func, "name", None)
        return f"CFunctionCall:{callee}"
    return type(node).__name__


@cython.ccall
def _debug_indexed_store_lvalue_candidate_8616(
    lhs: object,
    rhs: object,
    *,
    lhs_name: object,
    lhs_already_matches: cython.bint,
    source_replacement: object,
    fact: IndexedSegmentedGlobalStoreEvidence8616,
) -> None:
    if not os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"):
        return
    with contextlib.suppress(Exception):
        rhs_text = str(rhs)
    if "rhs_text" not in locals():
        rhs_text = type(rhs).__name__ if rhs is not None else "None"
    log.warning(
        "[seg-global-store-lvalue] lhs=%s lhs_name=%s lhs_matches=%s source_replacement=%s fact=(base=%#x width=%d index_stack=%d shift=%d source_base=%s source_width=%s source_index=%s source_shift=%s) rhs=%s rhs_rendered=%s",
        type(lhs).__name__,
        lhs_name,
        lhs_already_matches,
        type(source_replacement).__name__ if source_replacement is not None else "None",
        fact.base_offset & 0xFFFF,
        fact.width,
        fact.index_stack_offset,
        fact.index_shift,
        None if fact.source_base_offset is None else hex(fact.source_base_offset & 0xFFFF),
        fact.source_width,
        fact.source_index_stack_offset,
        fact.source_index_shift,
        type(rhs).__name__ if rhs is not None else "None",
        rhs_text,
    )


def _debug_indexed_expr_refusal_8616(reason: object, node: object, **fields: object) -> None:
    arg: object
    if not os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"):
        return
    extras = " ".join(f"{key}={value}" for key, value in builtins.iter(sorted(tuple(fields.items()))))
    rendered = _debug_c_repr_8616(node)
    call_name = _cfunction_call_name_8616(node)
    arg_shapes: tuple[tuple[str, str], ...] = ()
    if isinstance(node, CFunctionCall):
        rendered_args = []
        for arg in tuple(node.args or ()):
            arg_text = type(arg).__name__
            with contextlib.suppress(Exception):
                arg_text = _debug_c_repr_8616(arg)
            rendered_args.append((type(arg).__name__, arg_text))
        arg_shapes = tuple(rendered_args)
    log.warning(
        "[seg-global-indexed] refused reason=%s %s node=%s call=%s args=%s rendered=%s",
        reason,
        extras,
        type(node).__name__,
        call_name,
        arg_shapes,
        rendered,
    )


@cython.ccall
def _record_stack_aggregate_type_fact_8616(
    codegen: object,
    stack_variable: SimStackVariable,
    width: cython.longlong,
    struct_type: SimStruct,
) -> None:
    """Persist one proven stack aggregate type across later CFunction rebuilds."""
    existing: object

    offset = stack_variable.offset
    base = stack_variable.base
    if not isinstance(offset, int) or not isinstance(base, str) or width <= 0:
        return
    fact = StackAggregateTypeFact8616(base, offset, width, struct_type)
    typed_codegen = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
    try:
        existing_facts = typed_codegen._inertia_stack_aggregate_type_facts_8616
    except AttributeError:
        existing_facts = ()
    retained: list[StackAggregateTypeFact8616] = []
    for existing in existing_facts:
        if operator.ne(existing.base, fact.base) or operator.ne(existing.offset, fact.offset):
            retained.append(existing)
            continue
        if operator.ne(existing.width, fact.width) or operator.ne(existing.struct_type, fact.struct_type):
            raise PipelineHardError(
                "conflicting stack aggregate type facts "
                f"base={fact.base} offset={fact.offset:#x} "
                f"existing={existing.struct_type!r} candidate={fact.struct_type!r}"
            )
    retained.append(fact)
    typed_codegen._inertia_stack_aggregate_type_facts_8616 = tuple(dict.fromkeys(retained))


@cython.ccall
def _record_named_global_aggregate_type_fact_8616(
    codegen: object,
    global_name: object,
    struct_type: SimStruct,
    array_len: object,
    *,
    allow_layout_equivalent_type_upgrade: cython.bint = False,
) -> cython.bint:
    """Persist one proven global aggregate across later CFunction rebuilds."""
    existing: object

    normalized_name = _sanitize_identifier_8616(global_name)
    if (
        not normalized_name
        or not struct_type.name
        or array_len is None
        or (isinstance(array_len, int) and array_len <= 0)
    ):
        return False
    identity_strength = (
        AggregateTypeIdentityStrength8616.PROJECT_COPY_FAMILY
        if allow_layout_equivalent_type_upgrade
        else AggregateTypeIdentityStrength8616.FUNCTION_LOCAL
    )
    fact = NamedGlobalAggregateTypeFact8616(
        normalized_name,
        struct_type,
        array_len,
        identity_strength,
    )
    typed_codegen = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
    try:
        existing_facts = typed_codegen._inertia_named_global_aggregate_type_facts_8616
    except AttributeError:
        existing_facts = ()
    retained: list[NamedGlobalAggregateTypeFact8616] = []
    upgraded = False
    for existing in existing_facts:
        if operator.ne(existing.global_name, fact.global_name):
            retained.append(existing)
            continue
        same_type = operator.eq(existing.struct_type, fact.struct_type)
        layout_equivalent = _global_aggregate_layouts_equivalent_8616(
            existing.struct_type,
            fact.struct_type,
        )
        if not same_type and not layout_equivalent:
            raise PipelineHardError(
                "conflicting named global aggregate facts "
                f"name={fact.global_name} existing={existing.struct_type!r} candidate={fact.struct_type!r}"
            )
        existing_is_project = (
            existing.identity_strength
            is AggregateTypeIdentityStrength8616.PROJECT_COPY_FAMILY
        )
        candidate_is_project = (
            fact.identity_strength
            is AggregateTypeIdentityStrength8616.PROJECT_COPY_FAMILY
        )
        if not same_type and existing_is_project == candidate_is_project:
            raise PipelineHardError(
                "conflicting equal-strength named global aggregate identities "
                f"name={fact.global_name} existing={existing.struct_type!r} candidate={fact.struct_type!r}"
            )
        if existing_is_project and not candidate_is_project:
            fact = replace(
                existing,
                array_len=merge_global_array_extents_8616(
                    existing.array_len,
                    fact.array_len,
                ),
            )
        else:
            upgraded = upgraded or (not same_type and candidate_is_project)
            fact = replace(
                fact,
                array_len=merge_global_array_extents_8616(
                    existing.array_len,
                    fact.array_len,
                ),
            )
    retained.append(fact)
    typed_codegen._inertia_named_global_aggregate_type_facts_8616 = tuple(dict.fromkeys(retained))
    return upgraded


@cython.ccall
def _preferred_named_global_aggregate_type_8616(
    codegen: object,
    global_name: object,
    candidate: SimStruct,
) -> SimStruct:
    """Reuse a stronger project-family type over an equivalent local candidate."""
    existing: object

    normalized_name = _sanitize_identifier_8616(global_name)
    typed_codegen = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
    try:
        existing_facts = typed_codegen._inertia_named_global_aggregate_type_facts_8616
    except AttributeError:
        return candidate
    for existing in existing_facts:
        if (
            operator.ne(existing.global_name, normalized_name)
            or existing.identity_strength
            is not AggregateTypeIdentityStrength8616.PROJECT_COPY_FAMILY
        ):
            continue
        if not _global_aggregate_layouts_equivalent_8616(existing.struct_type, candidate):
            raise PipelineHardError(
                "project-family global aggregate conflicts with local layout "
                f"name={normalized_name} existing={existing.struct_type!r} candidate={candidate!r}"
            )
        return existing.struct_type
    return candidate


@cython.dataclasses.dataclass
class _StackTypePromotionRun8616:
    """State for one stack-storage type promotion across codegen indexes."""

    codegen: CodegenBoundary8616
    expr: CVariable
    width: cython.longlong
    target_type: SimType
    declaration_type: SimType
    offset: cython.longlong
    base: object
    stack_variable: SimStackVariable
    variable_manager: _VariableManagerTypeBoundary8616 | None
    cfunc: object

    @cython.ccall
    def promote_manager_type(self, variable: SimVariable) -> None:
        """Apply the recovered type to one exact variable-manager identity."""

        if self.variable_manager is None:
            return
        if isinstance(self.target_type, SimStruct) and self.target_type.name:
            self.variable_manager.set_variable_type(
                variable,
                self.target_type,
                name=self.target_type.name,
                override_bot=True,
                all_unified=True,
            )
            return
        self.variable_manager.set_variable_type(
            variable,
            self.target_type,
            override_bot=True,
            all_unified=True,
        )

    @cython.ccall
    def promote_cvar(self, node: object) -> None:
        """Promote one CVariable while preserving a dynamic boundary: angr codegen unification metadata."""
        unified: object

        if not isinstance(node, CVariable):
            return
        node_var = node.variable
        if not isinstance(node_var, SimStackVariable):
            return
        if operator.ne(node_var.offset, self.offset) or operator.ne(node_var.base, self.stack_variable.base):
            return
        self.promote_manager_type(node_var)
        if isinstance(node_var.size, int) and int(node_var.size) < self.width:
            with contextlib.suppress(Exception):
                node_var.size = self.width
        if operator.ne(node.variable_type, self.target_type):
            with contextlib.suppress(Exception):
                node.variable_type = self.target_type
        unified = getattr(node, "unified_variable", None)
        if unified is not None and operator.ne(getattr(unified, "variable_type", None), self.target_type):
            with contextlib.suppress(Exception):
                unified.variable_type = self.target_type

    @cython.ccall
    def promote_variables_in_use(self) -> None:
        """Promote identities tracked by the codegen variables_in_use index."""
        variables_in_use: object
        cvar: object
        indexed_variable: object

        # Dynamic boundary: angr CFunction variable indexes are optional on synthetic codegen surfaces.
        variables_in_use = getattr(self.cfunc, "variables_in_use", None)
        if not isinstance(variables_in_use, dict):
            return
        for indexed_variable, cvar in tuple(variables_in_use.items()):
            if isinstance(indexed_variable, SimStackVariable):  # noqa: SIM102
                if operator.eq(indexed_variable.offset, self.offset) and operator.eq(indexed_variable.base, self.base):
                    self.promote_manager_type(indexed_variable)
                    with contextlib.suppress(Exception):
                        indexed_variable.size = max(int(indexed_variable.size or 0), self.width)
            self.promote_cvar(cvar)

    @cython.ccall
    def promote_unified_locals(self) -> object:
        """Promote unified local entries; returns the index for debug use."""
        unified_locals: object
        _vartype: object
        cvariable: object
        entries: object
        variable: object

        # Dynamic boundary: angr CFunction unification metadata is optional across codegen versions.
        unified_locals = getattr(self.cfunc, "unified_local_vars", None)
        if not isinstance(unified_locals, dict):
            return unified_locals
        for variable, entries in tuple(unified_locals.items()):
            if not isinstance(variable, SimStackVariable):
                continue
            if operator.ne(variable.offset, self.offset) or operator.ne(variable.base, self.base):
                continue
            self.promote_manager_type(variable)
            with contextlib.suppress(Exception):
                variable.size = max(int(variable.size or 0), self.width)
            if isinstance(entries, set):
                new_entries = set()
                for cvariable, _vartype in entries:
                    self.promote_cvar(cvariable)
                    new_entries.add((cvariable, self.declaration_type))
                unified_locals[variable] = new_entries
        return unified_locals

    @cython.ccall
    def promote_manager_variables(self) -> None:
        """Promote exact identities in the manager inventory when available."""
        managed_variable: object

        if self.variable_manager is None:
            return
        try:
            managed_variables = tuple(self.variable_manager.get_variables())
        except AttributeError:
            # Dynamic boundary: small synthetic managers may expose only type
            # assignment, not their complete variable inventory.
            managed_variables = ()
        for managed_variable in managed_variables:
            if _same_stack_storage_8616(managed_variable, self.stack_variable):
                self.promote_manager_type(managed_variable)

    def debug_dump(self, unified_locals: object) -> None:
        """Emit the optional promotion trace for diagnostics."""
        debug_variable: object

        manager_types: list[str] = []
        if self.variable_manager is not None:
            try:
                debug_variables = tuple(self.variable_manager.get_variables())
            except AttributeError:
                debug_variables = ()
            for debug_variable in debug_variables:
                if not _same_stack_storage_8616(debug_variable, self.stack_variable):
                    continue
                try:
                    debug_type = self.variable_manager.get_variable_type(debug_variable)
                except (AttributeError, KeyError):
                    debug_type = None
                manager_types.append(repr(debug_type))
        unified_types: tuple[str, ...] = ()
        if isinstance(unified_locals, dict):
            unified_types = tuple(
                repr(vartype)
                for variable, entries in builtins.iter(tuple(unified_locals.items()))
                if _same_stack_storage_8616(variable, self.stack_variable)
                for _cvar, vartype in iter(entries)
            )
        log.warning(
            "[seg-global-stack-type] offset=%#x width=%d target=%r declaration=%r manager=%s "
            "manager_types=%s unified_types=%s",
            self.offset & 0xFFFF,
            self.width,
            self.target_type,
            self.declaration_type,
            self.variable_manager is not None,
            tuple(manager_types),
            unified_types,
        )


@cython.ccall
def _stack_type_promotion_run_8616(
    codegen: CodegenBoundary8616,
    expr: object,
    width: cython.longlong,
    target_type: SimType,
) -> _StackTypePromotionRun8616 | None:
    """Resolve the promotion identity and build the run state, or refuse."""
    cfunc: object
    registered_type: object

    if width <= 0 or not isinstance(expr, CVariable):
        return None
    stack_variable = expr.variable
    if not isinstance(stack_variable, SimStackVariable):
        return None
    offset = stack_variable.offset
    if not isinstance(offset, int):
        return None
    base = stack_variable.base
    if isinstance(target_type, SimStruct):
        _record_stack_aggregate_type_fact_8616(codegen, stack_variable, width, target_type)
    declaration_type: SimType = target_type
    if isinstance(target_type, SimStruct):
        registered_type = _register_codegen_struct_type_8616(codegen, target_type)
        if registered_type is not None:
            declaration_type = registered_type

    cfunc = _codegen_cfunc_optional_8616(codegen)
    variable_manager: _VariableManagerTypeBoundary8616 | None = None
    if cfunc is not None:
        typed_cfunc = typing.cast(_CFunctionTypeBoundary8616, cfunc)
        try:
            variable_manager = typed_cfunc.variable_manager
        except AttributeError:
            # Dynamic boundary: synthetic CFunction fixtures may omit angr's
            # variable manager.
            variable_manager = None

    return _StackTypePromotionRun8616(
        codegen=codegen,
        expr=expr,
        width=width,
        target_type=target_type,
        declaration_type=declaration_type,
        offset=offset,
        base=base,
        stack_variable=stack_variable,
        variable_manager=variable_manager,
        cfunc=cfunc,
    )


@cython.ccall
def _promote_stack_value_expr_to_type_8616(
    codegen: CodegenBoundary8616,
    expr: object,
    width: cython.longlong,
    target_type: SimType,
) -> None:
    """Promote one stack storage identity across angr codegen variable indexes."""
    run: object
    node: object
    root: object

    run = _stack_type_promotion_run_8616(codegen, expr, width, target_type)
    if run is None:
        return
    run.promote_manager_variables()
    run.promote_cvar(expr)
    run.promote_variables_in_use()
    unified_locals = run.promote_unified_locals()
    for root in _cfunc_roots_8616(run.cfunc):
        for node in _iter_c_nodes_deep_8616(root):
            run.promote_cvar(node)
    if os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"):
        run.debug_dump(unified_locals)


@cython.ccall
def _is_aggregate_stack_type_8616(candidate: object) -> cython.bint:
    """Return whether one angr type preserves a recovered aggregate layout."""

    if isinstance(candidate, SimStruct):
        return True
    return isinstance(candidate, TypeRef) and isinstance(candidate.type, SimStruct)


@cython.ccall
def _stack_type_matches_fact_8616(candidate: object, fact: StackAggregateTypeFact8616) -> cython.bint:
    """Return whether one declaration type matches the exact recorded layout."""

    resolved = candidate.type if isinstance(candidate, TypeRef) else candidate
    return isinstance(resolved, SimStruct) and operator.eq(resolved, fact.struct_type)


@cython.ccall
def _same_stack_storage_8616(candidate: object, target: SimStackVariable) -> cython.bint:
    """Return whether a dynamic variable denotes the same BP stack identity."""

    return (
        isinstance(candidate, SimStackVariable)
        and operator.eq(candidate.offset, target.offset)
        and operator.eq(candidate.base, target.base)
    )


@cython.ccall
def _variables_in_use_have_aggregate_type_8616(
    cfunc: _CFunctionTypeBoundary8616,
    stack_variable: SimStackVariable,
) -> cython.bint:
    """Probe the variables_in_use index for an aggregate declaration."""
    cvar: object
    variable: object

    try:
        variables_in_use = cfunc.variables_in_use
    except AttributeError:
        variables_in_use = {}
    for variable, cvar in tuple(variables_in_use.items()):
        if not _same_stack_storage_8616(variable, stack_variable):
            continue
        if _is_aggregate_stack_type_8616(cvar.variable_type):
            return True
        try:
            manager_type = cfunc.variable_manager.get_variable_type(variable)
        except (AttributeError, KeyError):
            manager_type = None
        if _is_aggregate_stack_type_8616(manager_type):
            return True
    return False


@cython.ccall
def _managed_variables_have_aggregate_type_8616(
    cfunc: _CFunctionTypeBoundary8616,
    stack_variable: SimStackVariable,
) -> cython.bint:
    """Probe the variable-manager inventory for an aggregate declaration."""
    variable: object

    try:
        managed_variables = tuple(cfunc.variable_manager.get_variables())
    except AttributeError:
        managed_variables = ()
    for variable in managed_variables:
        if not _same_stack_storage_8616(variable, stack_variable):
            continue
        try:
            manager_type = cfunc.variable_manager.get_variable_type(variable)
        except (AttributeError, KeyError):
            manager_type = None
        if _is_aggregate_stack_type_8616(manager_type):
            return True
    return False


def _unified_locals_have_aggregate_type_8616(
    cfunc: _CFunctionTypeBoundary8616,
    stack_variable: SimStackVariable,
) -> cython.bint:
    """Probe unified-local entries for an aggregate declaration."""
    entries: object
    variable: object

    try:
        unified_locals = cfunc.unified_local_vars
    except AttributeError:
        unified_locals = {}
    for variable, entries in tuple(unified_locals.items()):
        if not _same_stack_storage_8616(variable, stack_variable):
            continue
        if any(
            _is_aggregate_stack_type_8616(vartype) or _is_aggregate_stack_type_8616(cvar.variable_type)
            for cvar, vartype in iter(entries)
        ):
            return True
    return False


@cython.ccall
def _cfunc_roots_have_aggregate_type_8616(
    cfunc: _CFunctionTypeBoundary8616,
    stack_variable: SimStackVariable,
) -> cython.bint:
    """Probe all codegen roots for an aggregate-typed stack CVariable."""
    node: object
    root: object

    for root in _cfunc_roots_8616(cfunc):
        for node in _iter_c_nodes_deep_8616(root):
            if (
                isinstance(node, CVariable)
                and _same_stack_storage_8616(node.variable, stack_variable)
                and _is_aggregate_stack_type_8616(node.variable_type)
            ):
                return True
    return False


@cython.ccall
def _stack_storage_has_aggregate_type_8616(codegen: object, expr: CVariable) -> cython.bint:
    """Check all angr declaration indexes for stronger aggregate type evidence."""
    cfunc_raw: object

    stack_variable = expr.variable
    if not isinstance(stack_variable, SimStackVariable):
        return False
    if _is_aggregate_stack_type_8616(expr.variable_type):
        return True
    cfunc_raw = _codegen_cfunc_optional_8616(codegen)
    if cfunc_raw is None:
        return False
    cfunc = typing.cast(_CFunctionTypeBoundary8616, cfunc_raw)
    return bool(
        _variables_in_use_have_aggregate_type_8616(cfunc, stack_variable)
        or _managed_variables_have_aggregate_type_8616(cfunc, stack_variable)
        or _unified_locals_have_aggregate_type_8616(cfunc, stack_variable)
        or _cfunc_roots_have_aggregate_type_8616(cfunc, stack_variable)
    )


def _named_global_aggregate_facts_8616(
    typed_codegen: _CodegenStackAggregateFactBoundary8616,
) -> tuple[tuple[NamedGlobalAggregateTypeFact8616, ...], tuple[object, ...]]:
    """Normalize the persistent named-aggregate facts and return (facts, raw)."""

    try:
        raw_facts = typed_codegen._inertia_named_global_aggregate_type_facts_8616
    except AttributeError:
        raw_facts = ()
    facts = tuple(
        dict.fromkeys(
            fact
            for fact in iter(raw_facts)
            if isinstance(fact, NamedGlobalAggregateTypeFact8616)
            and isinstance(fact.global_name, str)
            and bool(fact.global_name)
            and isinstance(fact.struct_type, SimStruct)
            and (
                fact.array_len is GlobalDeclarationArrayExtent8616.UNKNOWN
                or (isinstance(fact.array_len, int)
                and fact.array_len > 0)
            )
        )
    )
    return facts, raw_facts


@cython.ccall
def reapply_proven_named_global_aggregate_types_8616(codegen: object) -> cython.bint:
    """Replay Lowering-owned named aggregate declarations and expression types."""
    cfunc: object
    registered_type: object
    fact: object

    typed_codegen = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
    facts, raw_facts = _named_global_aggregate_facts_8616(typed_codegen)
    cfunc = _codegen_cfunc_optional_8616(codegen)
    classified = 0
    materialized = 0
    failures = 0
    changed = False
    if cfunc is not None:
        for fact in facts:
            registered_type = _register_codegen_struct_type_8616(codegen, fact.struct_type)
            if registered_type is None:
                continue
            classified += 1
            declaration_type = _two_byte_global_struct_declaration_ctype_from_type_8616(
                fact.struct_type,
                registered=True,
            )
            replace_global_declaration_spec_from_stronger_typed_evidence_8616(
                codegen,
                ctype=declaration_type,
                name=fact.global_name,
                array_len=fact.array_len,
            )
            if _named_global_aggregate_declaration_materialized_8616(
                codegen,
                fact,
                declaration_type,
            ):
                materialized += 1
                changed = True
            else:
                failures += 1
        expression_stats = _replay_named_global_aggregate_expression_types_8616(
            codegen,
            cfunc,
            facts,
        )
        typed_codegen._inertia_named_global_aggregate_expression_replay_stats_8616 = (
            expression_stats
        )
        changed = expression_stats.changed or changed
    stats = NamedGlobalAggregateTypeReplayStats8616(
        raw_fact_count=len(raw_facts),
        normalized_fact_count=len(facts),
        classified_fact_count=classified,
        materialized_count=materialized,
        failure_count=failures,
    )
    typed_codegen._inertia_named_global_aggregate_type_replay_stats_8616 = stats
    if classified > 0 and materialized == 0:
        raise PipelineHardError(
            "named global aggregate replay classified facts without materialization "
            f"raw={stats.raw_fact_count} normalized={stats.normalized_fact_count} "
            f"classified={classified} failures={failures}"
        )
    return changed


@cython.ccall
def _registered_type_store_8616(
    cfunc: object,
) -> _TypeStoreBoundary8616 | None:
    """Resolve the angr type store, tolerating compact synthetic managers."""

    try:
        return typing.cast(_CFunctionTypeBoundary8616, cfunc).variable_manager.types
    except AttributeError:
        return None


def _reconcile_one_aggregate_declaration_8616(
    typed_codegen: _CodegenStackAggregateFactBoundary8616,
    codegen: object,
    type_store: _TypeStoreBoundary8616,
    registered_types: object,
    fact: NamedGlobalAggregateTypeFact8616,
) -> tuple[cython.bint, cython.bint, cython.bint]:
    """Reconcile one fact; returns (classified, materialized, changed)."""

    resolved_types = tuple(
        registered_type.type if isinstance(registered_type, TypeRef) else registered_type
        for registered_type in iter(registered_types)
    )
    if not any(
        named_global_aggregate_types_match_8616(
            candidate,
            fact.struct_type,
        )
        for candidate in iter(resolved_types)
    ):
        try:
            registered_type = type_store[fact.struct_type.name]
        except (KeyError, TypeError):
            return False, False, False
        resolved_type = registered_type.type if isinstance(registered_type, TypeRef) else registered_type
        if not named_global_aggregate_types_match_8616(
            resolved_type,
            fact.struct_type,
        ):
            return False, False, False
    if not fact.struct_type.name:
        return False, False, False
    declaration_type = _two_byte_global_struct_declaration_ctype_from_type_8616(
        fact.struct_type,
        registered=True,
    )
    record_named_type_definitions_8616(
        codegen,
        (_two_byte_global_struct_typedef_8616(fact.struct_type),),
    )
    before = tuple(typed_codegen._inertia_global_declaration_specs_8616)
    replace_global_declaration_spec_from_stronger_typed_evidence_8616(
        codegen,
        ctype=declaration_type,
        name=fact.global_name,
        array_len=fact.array_len,
    )
    if _named_global_aggregate_declaration_materialized_8616(
        codegen,
        fact,
        declaration_type,
    ):
        return True, True, operator.ne(before, tuple(typed_codegen._inertia_global_declaration_specs_8616))
    return True, False, False


def reconcile_registered_named_global_aggregate_declarations_8616(codegen: object) -> cython.bint:
    """Reconcile rollback-restored declarations with the live angr type store.

    Validation rollback may restore an earlier inline declaration while
    retaining a matching registered ``TypeRef`` in the rebuilt CFunction.
    This consumer uses only persistent Lowering facts and that typed registry;
    it does not inspect rendered C.
    """
    cfunc: object
    type_store: object
    fact: object

    initialize_global_declaration_specs_8616(codegen)
    typed_codegen = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
    facts, raw_facts = _named_global_aggregate_facts_8616(typed_codegen)
    cfunc = _codegen_cfunc_optional_8616(codegen)
    classified = 0
    materialized = 0
    failures = 0
    changed = False
    registered_types: tuple[SimType, ...] = ()
    if cfunc is not None:
        type_store = _registered_type_store_8616(cfunc)
        if type_store is not None:
            try:
                registered_types = tuple(type_store.iter_own())
            except AttributeError:
                # Dynamic boundary: compact synthetic type stores may expose
                # keyed access without angr's TypeStore iterator.
                registered_types = ()
            for fact in facts:
                one_classified, one_materialized, one_changed = (
                    _reconcile_one_aggregate_declaration_8616(
                        typed_codegen, codegen, type_store, registered_types, fact
                    )
                )
                classified += int(one_classified)
                materialized += int(one_materialized)
                failures += int(one_classified and not one_materialized)
                changed = changed or one_changed
    stats = NamedGlobalAggregateTypeReplayStats8616(
        raw_fact_count=len(raw_facts),
        normalized_fact_count=len(facts),
        classified_fact_count=classified,
        materialized_count=materialized,
        failure_count=failures,
    )
    typed_codegen._inertia_named_global_aggregate_declaration_reconcile_stats_8616 = stats
    _seg_global_debug_log_8616(
        "[named-global-aggregate-reconcile] raw=%d normalized=%d classified=%d "
        "materialized=%d failures=%d cfunc=%s facts=%s registered=%s specs=%s",
        stats.raw_fact_count,
        stats.normalized_fact_count,
        stats.classified_fact_count,
        stats.materialized_count,
        stats.failure_count,
        cfunc is not None,
        tuple((fact.global_name, fact.struct_type.name, fact.array_len) for fact in iter(facts)),
        tuple(repr(registered_type) for registered_type in iter(registered_types)),
        tuple(typed_codegen._inertia_global_declaration_specs_8616),
    )
    if classified > 0 and materialized == 0:
        raise PipelineHardError(
            "named global aggregate declaration reconcile classified facts without materialization "
            f"raw={stats.raw_fact_count} normalized={stats.normalized_fact_count} "
            f"classified={classified} failures={failures}"
        )
    changed = reconcile_recorded_cod_global_storage_identities_8616(codegen) or changed
    changed = reconcile_strong_global_declaration_specs_8616(codegen) or changed
    return changed


@cython.ccall
def _global_aggregate_layouts_equivalent_8616(
    candidate: object,
    expected: SimStruct,
) -> cython.bint:
    """Return whether two named structs have the same exact physical layout."""
    expected_field: object
    field_name: object

    if not isinstance(candidate, SimStruct) or operator.ne(candidate.pack, expected.pack):
        return False
    if operator.ne(tuple(candidate.fields), tuple(expected.fields)):
        return False
    for field_name, expected_field in expected.fields.items():
        candidate_field = candidate.fields[field_name]
        if not isinstance(candidate_field, SimTypeChar) or not isinstance(
            expected_field, SimTypeChar
        ):
            return False
        if operator.ne(candidate_field.signed, expected_field.signed):
            return False
    return True


@cython.ccall
def named_global_aggregate_types_match_8616(
    candidate: object,
    expected: SimStruct,
) -> cython.bint:
    """Return whether two angr types carry the same exact named byte layout."""
    expected_field: object
    field_name: object

    if not isinstance(candidate, SimStruct):
        return False
    if operator.ne(candidate.name, expected.name) or operator.ne(candidate.pack, expected.pack):
        return False
    if operator.ne(tuple(candidate.fields), tuple(expected.fields)):
        return False
    for field_name, expected_field in expected.fields.items():
        candidate_field = candidate.fields[field_name]
        if not isinstance(candidate_field, SimTypeChar) or not isinstance(expected_field, SimTypeChar):
            return False
        if operator.ne(candidate_field.signed, expected_field.signed):
            return False
    return True


@cython.ccall
def _named_global_aggregate_declaration_materialized_8616(
    codegen: object,
    fact: NamedGlobalAggregateTypeFact8616,
    declaration_type: NamedAggregateDeclarationCType8616,
) -> cython.bint:
    """Return whether the serialized declaration contains the registered view."""
    spec: object

    typed_codegen = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
    try:
        specs = tuple(typing.cast(Iterable[object], typed_codegen._inertia_global_declaration_specs_8616))
    except AttributeError:
        return False
    for spec in specs:
        if not isinstance(spec, (tuple, list)) or len(spec) != 3:
            continue
        ctype, name, array_len = spec
        extent_materialized = (
            fact.array_len is GlobalDeclarationArrayExtent8616.UNKNOWN
            and (
                array_len is GlobalDeclarationArrayExtent8616.UNKNOWN
                or (isinstance(array_len, int)
                and array_len > 0)
            )
        ) or (
            isinstance(fact.array_len, int)
            and isinstance(array_len, int)
            and array_len >= fact.array_len
        )
        if operator.eq(ctype, declaration_type.c_name) and operator.eq(name, fact.global_name) and extent_materialized:
            return True
    return False


def reapply_proven_stack_aggregate_types_8616(codegen: object) -> cython.bint:
    """Replay Lowering-owned aggregate types after a CFunction lifecycle rebuild.

    This consumer does not infer types from rendered C or expression shape. It
    applies only persistent facts recorded when binary load-site evidence first
    classified and materialized the aggregate stack copy.
    """
    cfunc: object
    entries: object
    fact: object
    root: object

    typed_codegen = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
    try:
        raw_facts = typed_codegen._inertia_stack_aggregate_type_facts_8616
    except AttributeError:
        raw_facts = ()
    facts = tuple(
        dict.fromkeys(
            fact
            for fact in iter(raw_facts)
            if isinstance(fact, StackAggregateTypeFact8616)
            and isinstance(fact.base, str)
            and isinstance(fact.offset, int)
            and fact.width > 0
        )
    )
    cfunc = _codegen_cfunc_optional_8616(codegen)
    classified = 0
    materialized = 0
    failures = 0
    changed = False
    if cfunc is not None:
        candidates: list[CVariable] = []
        typed_cfunc = typing.cast(_CFunctionTypeBoundary8616, cfunc)
        with contextlib.suppress(AttributeError):
            candidates.extend(typed_cfunc.variables_in_use.values())
        try:
            for entries in typed_cfunc.unified_local_vars.values():
                candidates.extend(cvar for cvar, _vartype in iter(entries))
        except AttributeError:
            pass
        for root in _cfunc_roots_8616(cfunc):
            candidates.extend(node for node in builtins.iter(_iter_c_nodes_deep_8616(root)) if isinstance(node, CVariable))
        candidates = list({id(candidate): candidate for candidate in iter(candidates)}.values())
        for fact in facts:
            matching = [
                candidate
                for candidate in iter(candidates)
                if isinstance(candidate.variable, SimStackVariable)
                and operator.eq(candidate.variable.base, fact.base)
                and operator.eq(candidate.variable.offset, fact.offset)
            ]
            if not matching:
                continue
            classified += 1
            was_materialized = all(_stack_type_matches_fact_8616(candidate.variable_type, fact) for candidate in iter(matching))
            _promote_stack_value_expr_to_type_8616(codegen, matching[0], fact.width, fact.struct_type)
            if _stack_storage_has_aggregate_type_8616(codegen, matching[0]):
                materialized += 1
                changed = changed or not was_materialized
            else:
                failures += 1
    stats = StackAggregateTypeReplayStats8616(
        raw_fact_count=len(raw_facts),
        normalized_fact_count=len(facts),
        classified_fact_count=classified,
        materialized_count=materialized,
        failure_count=failures,
    )
    typed_codegen._inertia_stack_aggregate_type_replay_stats_8616 = stats
    if classified > 0 and materialized == 0:
        raise PipelineHardError(
            "stack aggregate type replay classified facts without materialization "
            f"raw={stats.raw_fact_count} normalized={stats.normalized_fact_count} "
            f"classified={classified} failures={failures}"
        )
    return changed


@cython.ccall
def _field_projection_source_8616(
    codegen: object,
    expression: object,
    fact: StackAggregateFieldProjectionFact8616,
) -> object:
    """Match one expression against a persistent stack field-projection fact."""
    cast_expr: object

    cast_expr = expression if isinstance(expression, CTypeCast) else None
    candidate = cast_expr.expr if cast_expr is not None else expression
    already_projected = False
    if isinstance(candidate, CVariableField):
        expected_field = _two_byte_global_struct_field_name_8616(fact.field_offset)
        if operator.ne(candidate.field.field, expected_field):
            return None
        candidate = candidate.variable
        already_projected = True
    if not isinstance(candidate, CVariable):
        return None
    variable = candidate.variable
    if not isinstance(variable, SimStackVariable) or operator.ne(variable.base, fact.source_base):
        return None
    source_offset = machine_bp_offset_for_stack_variable_8616(codegen, variable)
    if operator.ne(source_offset, fact.source_offset):
        return None
    return candidate, already_projected, cast_expr


def stack_aggregate_field_projection_facts_8616(
    codegen: object,
) -> object:
    """Return the owned typed stack field-projection fact contract."""

    typed_codegen = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
    try:
        facts = typed_codegen._inertia_stack_aggregate_field_projection_facts_8616
    except AttributeError:
        return ()
    if not isinstance(facts, tuple):
        raise TypeError(
            "stack aggregate field projection facts must be a tuple"
        )
    if not all(
        isinstance(fact, StackAggregateFieldProjectionFact8616)
        for fact in iter(facts)
    ):
        raise TypeError(
            "stack aggregate field projection facts must contain only "
            "StackAggregateFieldProjectionFact8616"
        )
    return facts


def named_global_aggregate_type_facts_8616(
    codegen: object,
) -> object:
    """Return the owned typed named-global aggregate fact contract."""

    typed_codegen = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
    try:
        facts = typed_codegen._inertia_named_global_aggregate_type_facts_8616
    except AttributeError:
        return ()
    if not isinstance(facts, tuple):
        raise TypeError("named global aggregate type facts must be a tuple")
    if not all(
        isinstance(fact, NamedGlobalAggregateTypeFact8616)
        for fact in iter(facts)
    ):
        raise TypeError(
            "named global aggregate type facts must contain only "
            "NamedGlobalAggregateTypeFact8616"
        )
    return facts


def indexed_global_stack_aggregate_copy_facts_8616(
    codegen: object,
) -> object:
    """Return the owned typed indexed-global aggregate-copy fact contract."""

    typed_codegen = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
    try:
        facts = typed_codegen._inertia_indexed_global_stack_aggregate_copy_facts_8616
    except AttributeError:
        return ()
    if not isinstance(facts, tuple):
        raise TypeError(
            "indexed global stack aggregate copy facts must be a tuple"
        )
    if not all(
        isinstance(fact, IndexedGlobalStackAggregateCopyFact8616)
        for fact in iter(facts)
    ):
        raise TypeError(
            "indexed global stack aggregate copy facts must contain only "
            "IndexedGlobalStackAggregateCopyFact8616"
        )
    return facts


@cython.ccall
def _field_projection_matches_8616(
    codegen: object,
    assignments: object,
    fact: StackAggregateFieldProjectionFact8616,
) -> object:
    """Collect assignments whose destination stores the projected field."""
    source_match: object
    assignment: object

    matches: list[tuple[CAssignment, CVariable, cython.bint, CTypeCast | None]] = []
    for assignment in assignments:
        destination = assignment.lhs
        if not isinstance(destination, CVariable):
            continue
        destination_variable = destination.variable
        destination_offset = (
            machine_bp_offset_for_stack_variable_8616(codegen, destination_variable)
            if isinstance(destination_variable, SimStackVariable)
            else None
        )
        if (
            not isinstance(destination_variable, SimStackVariable)
            or operator.ne(destination_variable.base, fact.destination_base)
            or operator.ne(destination_offset, fact.destination_offset)
        ):
            continue
        source_match = _field_projection_source_8616(codegen, assignment.rhs, fact)
        if source_match is not None:
            source, already_projected, cast_expr = source_match
            matches.append((assignment, source, already_projected, cast_expr))
    return matches


@cython.ccall
def _apply_field_projection_match_8616(
    codegen: object,
    fact: StackAggregateFieldProjectionFact8616,
    assignment: CAssignment,
    source: CVariable,
    already_projected: cython.bint,
    cast_expr: object,
) -> cython.bint:
    """Rewrite one matched assignment RHS to the proven field projection."""

    if already_projected and cast_expr is not None:
        return False
    if already_projected:
        field_expr = assignment.rhs
    else:
        field_expr = CVariableField(
            source,
            CStructField(
                fact.struct_type,
                fact.field_offset,
                _two_byte_global_struct_field_name_8616(fact.field_offset),
                codegen=codegen,
            ),
            codegen=codegen,
        )
    if cast_expr is not None:
        cast_expr.expr = field_expr
    else:
        assignment.rhs = CTypeCast(
            fact.cast_source_type,
            fact.cast_destination_type,
            field_expr,
            codegen=codegen,
        )
    return True


def reapply_proven_stack_aggregate_field_projections_8616(codegen: object) -> cython.bint:
    """Replay Lowering-owned field projections after a CFunction rebuild."""
    cast_expr: object
    cfunc: object
    already_projected: object
    assignment: object
    fact: object
    root: object
    source: object

    typed_codegen = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
    raw_facts = stack_aggregate_field_projection_facts_8616(codegen)
    facts = tuple(
        dict.fromkeys(
            fact
            for fact in iter(raw_facts)
            if isinstance(fact, StackAggregateFieldProjectionFact8616)
            and isinstance(fact.source_base, str)
            and isinstance(fact.destination_base, str)
            and isinstance(fact.source_offset, int)
            and isinstance(fact.destination_offset, int)
            and fact.field_offset >= 0
        )
    )
    cfunc = _codegen_cfunc_optional_8616(codegen)
    assignments: list[CAssignment] = []
    if cfunc is not None:
        for root in _cfunc_roots_8616(cfunc):
            assignments.extend(node for node in builtins.iter(_iter_c_nodes_deep_8616(root)) if isinstance(node, CAssignment))
    assignments = list({id(assignment): assignment for assignment in iter(assignments)}.values())
    classified = 0
    materialized = 0
    failures = 0
    changed = False
    for fact in facts:
        matches = _field_projection_matches_8616(codegen, assignments, fact)
        if not matches:
            continue
        classified += 1
        fact_materialized = False
        for assignment, source, already_projected, cast_expr in matches:
            if already_projected and cast_expr is not None:
                fact_materialized = True
                continue
            if _apply_field_projection_match_8616(
                codegen, fact, assignment, source, already_projected, cast_expr
            ):
                changed = True
            fact_materialized = True
        if fact_materialized:
            materialized += 1
        else:
            failures += 1
    stats = StackAggregateFieldProjectionReplayStats8616(
        raw_fact_count=len(raw_facts),
        normalized_fact_count=len(facts),
        classified_fact_count=classified,
        materialized_count=materialized,
        failure_count=failures,
    )
    typed_codegen._inertia_stack_aggregate_field_projection_replay_stats_8616 = stats
    if classified > 0 and materialized == 0:
        raise PipelineHardError(
            "stack aggregate field replay classified facts without materialization "
            f"raw={stats.raw_fact_count} normalized={stats.normalized_fact_count} "
            f"classified={classified} failures={failures}"
        )
    return changed


@cython.ccall
def _promote_stack_value_expr_to_width_8616(codegen: CodegenBoundary8616, expr: object, width: cython.longlong) -> None:
    """Promote stack value width across a dynamic boundary: angr codegen CFunction indexes."""

    if width <= 1 or not isinstance(expr, CVariable):
        return
    if _stack_storage_has_aggregate_type_8616(codegen, expr):
        if os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"):
            stack_variable = expr.variable
            stack_offset = stack_variable.offset if isinstance(stack_variable, SimStackVariable) else None
            log.warning(
                "[seg-global-stack-type] refused scalar demotion offset=%r width=%d",
                stack_offset,
                width,
            )
        return
    _promote_stack_value_expr_to_type_8616(codegen, expr, width, _type_for_width_8616(codegen, width))


@cython.ccall
def _stack_index_identity_and_adjustment_8616(
    codegen: object,
    expression: object,
) -> object:
    """Return one BP-stack index identity and its logical element adjustment."""
    amount: object
    base: object
    bp_offset: object

    if isinstance(expression, CTypeCast):
        return _stack_index_identity_and_adjustment_8616(codegen, expression.expr)
    if isinstance(expression, CVariable):
        variable = expression.variable
        if isinstance(variable, SimStackVariable) and isinstance(variable.base, str):
            bp_offset = machine_bp_offset_for_stack_variable_8616(codegen, variable)
            if bp_offset is not None:
                return variable.base, bp_offset, 0
        return None
    if not isinstance(expression, CBinaryOp) or expression.op not in {"Add", "Sub"}:
        return None
    base = _stack_index_identity_and_adjustment_8616(codegen, expression.lhs)
    amount = _constant_int_8616(expression.rhs)
    if base is None or amount is None:
        return None
    base_name, base_offset, adjustment = base
    return (
        base_name,
        base_offset,
        adjustment + amount if expression.op == "Add" else adjustment - amount,
    )


@cython.ccall
def _aggregate_copy_site_matches_8616(
    index_base: object,
    index_offset: cython.longlong,
    destination_base: object,
    logical_source_offset: cython.longlong,
    load_site: IndexedSegmentedGlobalLoadSiteEvidence8616,
    store_site: IndexedSegmentedGlobalStackStore8616,
) -> cython.bint:
    """Return whether the copy's index and site geometry prove one element."""

    return bool(
        index_base == "bp"
        and destination_base == "bp"
        and operator.eq(index_offset, load_site.index_stack_offset)
        and operator.eq(load_site.width, store_site.width)
        and load_site.width > 0
        and load_site.index_shift >= 0
        and operator.eq((1 << load_site.index_shift), load_site.width)
        and operator.eq(logical_source_offset, (load_site.base_offset & 0xFFFF))
    )


@cython.ccall
def _record_indexed_global_stack_aggregate_copy_fact_8616(
    codegen: object,
    *,
    source: CIndexedVariable,
    destination: CVariable,
    struct_type: SimStruct,
    load_site: IndexedSegmentedGlobalLoadSiteEvidence8616,
    store_site: IndexedSegmentedGlobalStackStore8616,
) -> None:
    """Persist one exact Lowering-proven whole aggregate copy."""
    destination_bp_offset: object
    index_identity: object
    existing: object

    source_variable = source.variable
    source_storage = (
        source_variable.variable
        if isinstance(source_variable, CVariable)
        else None
    )
    destination_storage = destination.variable
    index_identity = _stack_index_identity_and_adjustment_8616(codegen, source.index)
    destination_bp_offset = (
        machine_bp_offset_for_stack_variable_8616(codegen, destination_storage)
        if isinstance(destination_storage, SimStackVariable)
        else None
    )
    if not isinstance(source_storage, SimMemoryVariable) or not isinstance(source_storage.addr, int):
        return
    if (
        not isinstance(destination_storage, SimStackVariable)
        or not isinstance(destination_storage.base, str)
        or destination_bp_offset is None
        or index_identity is None
    ):
        return
    index_base, index_offset, index_adjustment = index_identity
    logical_source_offset = (
        source_storage.addr + index_adjustment * load_site.width
    ) & 0xFFFF
    if not _aggregate_copy_site_matches_8616(
        index_base,
        index_offset,
        destination_storage.base,
        logical_source_offset,
        load_site,
        store_site,
    ):
        return
    fact = IndexedGlobalStackAggregateCopyFact8616(
        source_global_offset=source_storage.addr & 0xFFFF,
        source_index_base=index_base,
        source_index_offset=index_offset,
        source_index_adjustment=index_adjustment,
        destination_base=destination_storage.base,
        destination_offset=destination_bp_offset,
        width=load_site.width,
        struct_type=struct_type,
        load_ins_addr=load_site.ins_addr,
        store_ins_addr=store_site.ins_addr,
    )
    typed_codegen = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
    try:
        existing_facts = typed_codegen._inertia_indexed_global_stack_aggregate_copy_facts_8616
    except AttributeError:
        existing_facts = ()
    retained: list[IndexedGlobalStackAggregateCopyFact8616] = []
    for existing in existing_facts:
        same_evidence = (
            operator.eq(existing.load_ins_addr, fact.load_ins_addr)
            and operator.eq(existing.store_ins_addr, fact.store_ins_addr)
        )
        if same_evidence and existing != fact:
            raise PipelineHardError(
                "conflicting indexed global stack aggregate copy facts "
                f"load={fact.load_ins_addr:#x} store={fact.store_ins_addr:#x}"
            )
        retained.append(existing)
    retained.append(fact)
    typed_codegen._inertia_indexed_global_stack_aggregate_copy_facts_8616 = tuple(
        dict.fromkeys(retained)
    )


def _promote_one_stack_assignment_aggregate_8616(
    codegen: CodegenBoundary8616,
    node: object,
    proven_copies: Mapping[
        tuple[cython.longlong, cython.longlong],
        list[
            tuple[
                IndexedSegmentedGlobalLoadSiteEvidence8616,
                IndexedSegmentedGlobalStackStore8616,
            ]
        ],
    ],
    promoted: object,
) -> None:
    """Promote one proven BP store destination to its aggregate type."""
    candidate_copies: object
    offset: object
    source_index: object

    if not isinstance(node, CAssignment):
        return
    lhs = node.lhs
    rhs = node.rhs
    if not isinstance(lhs, CVariable) or not isinstance(rhs, CIndexedVariable):
        return
    stack_variable = lhs.variable
    aggregate_type = rhs.type
    if (
        not isinstance(stack_variable, SimStackVariable)
        or int(stack_variable.size or 0) != 2
        or not _is_two_byte_global_struct_type_8616(aggregate_type)
    ):
        return
    offset = machine_bp_offset_for_stack_variable_8616(codegen, stack_variable)
    if offset is None:
        return
    identity = (offset, int(stack_variable.size))
    candidate_copies = proven_copies.get(identity, ())
    if not candidate_copies or identity in promoted:
        return
    _promote_stack_value_expr_to_type_8616(codegen, lhs, 2, aggregate_type)
    promoted.add(identity)
    source_index = _stack_index_identity_and_adjustment_8616(codegen, rhs.index)
    if source_index is None:
        return
    _index_base, index_offset, _index_adjustment = source_index
    matching_copies = tuple(
        (load, store)
        for load, store in iter(candidate_copies)
        if operator.eq(load.index_stack_offset, index_offset)
        and load.index_shift >= 0
        and operator.eq((1 << load.index_shift), load.width)
    )
    if len(matching_copies) != 1:
        return
    load_site, store_site = matching_copies[0]
    _record_indexed_global_stack_aggregate_copy_fact_8616(
        codegen,
        source=rhs,
        destination=lhs,
        struct_type=aggregate_type,
        load_site=load_site,
        store_site=store_site,
    )


@cython.ccall
def _promote_stack_assignment_aggregate_types_8616(
    codegen: CodegenBoundary8616,
    root: object,
    load_site_evidence: object,
) -> cython.longlong:
    """Propagate aggregate types only to exact binary-proven BP store destinations."""
    load: object
    node: object
    store: object

    promoted: set[tuple[cython.longlong, cython.longlong]] = set()
    proven_copies: dict[
        tuple[cython.longlong, cython.longlong],
        list[
            tuple[
                IndexedSegmentedGlobalLoadSiteEvidence8616,
                IndexedSegmentedGlobalStackStore8616,
            ]
        ],
    ] = {}
    for load in load_site_evidence:
        for store in load.stack_stores:
            if operator.ne(load.width, store.width):
                continue
            proven_copies.setdefault(
                (store.stack_offset, store.width),
                [],
            ).append((load, store))
    for node in _iter_c_nodes_deep_8616(root):
        _promote_one_stack_assignment_aggregate_8616(codegen, node, proven_copies, promoted)
    return len(promoted)


@cython.ccall
def _record_stack_aggregate_field_projection_fact_8616(
    codegen: object,
    destination: CVariable,
    source: CVariable,
    struct_type: SimStruct,
    field_offset: cython.longlong,
    cast_source_type: SimType | None,
    cast_destination_type: SimTypeChar,
) -> None:
    """Persist one typed stack field projection across CFunction rebuilds."""
    destination_offset: object
    source_offset: object
    existing: object

    destination_variable = destination.variable
    source_variable = source.variable
    if not isinstance(destination_variable, SimStackVariable) or not isinstance(source_variable, SimStackVariable):
        return
    destination_offset = machine_bp_offset_for_stack_variable_8616(codegen, destination_variable)
    source_offset = machine_bp_offset_for_stack_variable_8616(codegen, source_variable)
    if (
        not isinstance(destination_variable.base, str)
        or not isinstance(source_variable.base, str)
        or destination_offset is None
        or source_offset is None
    ):
        return
    fact = StackAggregateFieldProjectionFact8616(
        source_base=source_variable.base,
        source_offset=source_offset,
        destination_base=destination_variable.base,
        destination_offset=destination_offset,
        field_offset=field_offset,
        struct_type=struct_type,
        cast_source_type=cast_source_type,
        cast_destination_type=cast_destination_type,
    )
    typed_codegen = typing.cast(_CodegenStackAggregateFactBoundary8616, codegen)
    try:
        existing_facts = typed_codegen._inertia_stack_aggregate_field_projection_facts_8616
    except AttributeError:
        existing_facts = ()
    retained: list[StackAggregateFieldProjectionFact8616] = []
    for existing in existing_facts:
        same_storage = (
            operator.eq(existing.source_base, fact.source_base)
            and operator.eq(existing.source_offset, fact.source_offset)
            and operator.eq(existing.destination_base, fact.destination_base)
            and operator.eq(existing.destination_offset, fact.destination_offset)
        )
        if not same_storage:
            retained.append(existing)
            continue
        if (
            operator.ne(existing.field_offset, fact.field_offset)
            or operator.ne(existing.struct_type, fact.struct_type)
            or operator.ne(existing.cast_source_type, fact.cast_source_type)
            or operator.ne(existing.cast_destination_type, fact.cast_destination_type)
        ):
            raise PipelineHardError(
                "conflicting stack aggregate projection facts "
                f"source={fact.source_base}:{fact.source_offset:#x} "
                f"destination={fact.destination_base}:{fact.destination_offset:#x}"
            )
    retained.append(fact)
    typed_codegen._inertia_stack_aggregate_field_projection_facts_8616 = tuple(dict.fromkeys(retained))


@cython.ccall
def _record_char_cast_field_projection_facts_8616(
    codegen: CodegenBoundary8616,
    nodes: object,
) -> None:
    """Persist field-projection facts for cast assignments before rewriting."""
    projection: object
    assignment: object

    for assignment in nodes:
        if not isinstance(assignment, CAssignment):
            continue
        cast_expr = assignment.rhs
        if not isinstance(cast_expr, CTypeCast) or not isinstance(cast_expr.dst_type, SimTypeChar):
            continue
        projection = project_proven_aggregate_byte_8616(
            cast_expr.expr, codegen, _resolve_two_byte_global_struct_type_8616,
        )
        if projection is None or not isinstance(assignment.lhs, CVariable):
            continue
        if not isinstance(projection.variable, CVariable):
            continue
        _record_stack_aggregate_field_projection_fact_8616(
            codegen,
            assignment.lhs,
            projection.variable,
            projection.field.struct_type,
            projection.field.offset,
            cast_expr.src_type,
            cast_expr.dst_type,
        )


@cython.ccall
def _project_char_cast_nodes_8616(
    codegen: CodegenBoundary8616,
    nodes: object,
) -> cython.longlong:
    """Rewrite ``(char)aggregate`` casts to casts of their projected field."""
    projection: object
    node: object

    projected = 0
    for node in nodes:
        if not isinstance(node, CTypeCast) or not isinstance(node.dst_type, SimTypeChar):
            continue
        projection = project_proven_aggregate_byte_8616(
            node.expr, codegen, _resolve_two_byte_global_struct_type_8616,
        )
        if projection is None:
            continue
        node.expr = projection
        projected += 1
    return projected


@cython.ccall
def _project_byte_mask_and_nodes_8616(
    codegen: CodegenBoundary8616,
    nodes: object,
) -> cython.longlong:
    """Rewrite ``aggregate & 0xff`` masks to their projected field."""
    field_expr: object
    masked_aggregate_expr: object
    node: object

    projected = 0
    for node in nodes:
        if not isinstance(node, CBinaryOp) or node.op != "And":
            continue
        masked_aggregate_expr = None
        if _constant_int_8616(node.rhs) == 0xFF and isinstance(node.lhs, CExpression):
            masked_aggregate_expr = node.lhs
        elif _constant_int_8616(node.lhs) == 0xFF and isinstance(node.rhs, CExpression):
            masked_aggregate_expr = node.rhs
        if masked_aggregate_expr is None:
            continue
        field_expr = project_proven_aggregate_byte_8616(
            masked_aggregate_expr, codegen, _resolve_two_byte_global_struct_type_8616,
        )
        if field_expr is None:
            continue
        if masked_aggregate_expr is node.lhs:
            node.lhs = field_expr
        else:
            node.rhs = field_expr
        projected += 1
    return projected


@cython.ccall
def _project_two_byte_aggregate_char_casts_8616(codegen: CodegenBoundary8616, root: object) -> cython.longlong:
    """Project exact scalar byte uses after their source becomes an aggregate.

    A pre-promotion ``(char)word`` expression denotes the low byte.  Once the
    same two-byte storage is proven to be an aggregate, casting the aggregate
    itself is invalid C; its equivalent typed expression is a cast of field 0.
    A binary-proven ``word & 0xff`` zero-extension similarly applies to field 0.
    An exact eight-bit shift selects field 1 from the original object instead.
    """

    projected = 0
    nodes = tuple(_iter_c_nodes_deep_8616(root))
    _record_char_cast_field_projection_facts_8616(codegen, nodes)
    projected += _project_char_cast_nodes_8616(codegen, nodes)
    projected += _project_byte_mask_and_nodes_8616(codegen, nodes)
    return projected


def _replay_named_global_aggregate_expression_types_8616(
    codegen: CodegenBoundary8616,
    cfunc: object,
    facts: object,
) -> NamedGlobalAggregateExpressionReplayStats8616:
    """Restore aggregate element types on regenerated indexed-global nodes.

    angr may rebuild a ``CIndexedVariable`` with its pre-widening scalar type
    while Lowering's persistent declaration fact remains valid. Matching the
    exact Lowering-owned global identity restores that type before projecting
    scalar low-byte uses. Rendered C is never inspected.
    """
    current_type: object
    fact: object
    name: object
    node: object
    root: object

    facts_by_name = {fact.global_name: fact for fact in iter(facts)}
    raw_nodes: list[CIndexedVariable] = []
    for root in _cfunc_roots_8616(cfunc):
        raw_nodes.extend(
            node
            for node in builtins.iter(_iter_c_nodes_deep_8616(root))
            if isinstance(node, CIndexedVariable)
            and isinstance(node.variable, CVariable)
            and isinstance(node.variable.variable, SimMemoryVariable)
        )
    nodes_by_id = {id(node): node for node in iter(raw_nodes)}
    classified = 0
    materialized = 0
    failures = 0
    changed = False
    for node in nodes_by_id.values():
        name = _indexed_global_name_8616(node)
        fact = facts_by_name.get(name) if name is not None else None
        if fact is None:
            continue
        classified += 1
        current_type = _resolve_two_byte_global_struct_type_8616(node.type)
        if current_type is not None and not named_global_aggregate_types_match_8616(
            current_type, fact.struct_type
        ):
            failures += 1
            continue
        if current_type is None:
            # Third-party angr CIndexedVariable stores its element type in
            # this explicit runtime slot; ``type`` is a read-only property.
            node._type = TypeRef(fact.struct_type.name, fact.struct_type)
            changed = True
        if named_global_aggregate_types_match_8616(
            _resolve_two_byte_global_struct_type_8616(node.type), fact.struct_type
        ):
            materialized += 1
        else:
            failures += 1
    projected = 0
    for root in _cfunc_roots_8616(cfunc):
        projected += _project_two_byte_aggregate_char_casts_8616(codegen, root)
    if projected:
        changed = True
    stats = NamedGlobalAggregateExpressionReplayStats8616(
        raw_fact_count=len(raw_nodes),
        normalized_fact_count=len(nodes_by_id),
        classified_fact_count=classified,
        materialized_count=materialized,
        failure_count=failures,
        field_projection_count=projected,
        changed=changed,
    )
    if classified > 0 and (materialized == 0 or failures > 0):
        raise PipelineHardError(
            "named global aggregate expression replay did not materialize all classified facts "
            f"raw={stats.raw_fact_count} normalized={stats.normalized_fact_count} "
            f"classified={classified} materialized={materialized} failures={failures}"
        )
    return stats


def recover_compare_register_global_carriers_8616(
    summaries: object,
) -> tuple[CompareRegisterGlobalCarrierEvidence8616, ...]:
    """Recover register carriers that compare values loaded from globals."""
    source: object
    insn: object
    kind: object
    reg_name: object
    value: object

    reg_sources: dict[str, tuple[cython.longlong, cython.longlong]] = {}
    recovered: dict[tuple[str, cython.longlong], CompareRegisterGlobalCarrierEvidence8616] = {}

    for insn in summaries:
        mnemonic = insn.mnemonic.lower()
        if mnemonic == "mov" and insn.op0_kind == "reg":
            reg_name = str(insn.op0_value or "").lower()
            if insn.op1_kind == "direct_mem" and isinstance(insn.op1_value, int):
                width = int(insn.op1_size or insn.op0_size or 2)
                reg_sources[reg_name] = (int(insn.op1_value) & 0xFFFF, width)
            else:
                # ``pop(key, None)`` on a value-typed dict compiles to a
                # NULL-unsafe result check; the membership guard keeps the
                # identical behavior without it.
                reg_sources.pop(reg_name, None)
            continue

        if mnemonic == "cmp":
            for kind, value in ((insn.op0_kind, insn.op0_value), (insn.op1_kind, insn.op1_value)):
                if kind != "reg":
                    continue
                reg_name = str(value or "").lower()
                source = reg_sources.get(reg_name)
                if source is None:
                    continue
                offset, width = source
                recovered[(reg_name, offset)] = CompareRegisterGlobalCarrierEvidence8616(
                    reg_name=reg_name,
                    offset=offset,
                    width=width,
                )
            continue

        for reg_name in _written_registers_8616(insn):
            reg_sources.pop(reg_name, None)

    return tuple(recovered[key] for key in builtins.iter(sorted(recovered)))


def recover_dword_global_zero_test_evidence_8616(
    summaries: object,
) -> tuple[DwordGlobalZeroTestEvidence8616, ...]:
    """Recover MOV/OR/Jcc evidence that tests a direct dword global for zero."""
    high_address: object
    low_address: object
    next_insn: object
    prior: object
    index: object
    insn: object
    reg_name: object

    reg_sources: dict[str, tuple[cython.longlong, cython.longlong, int | None]] = {}
    recovered: dict[tuple[cython.longlong, str, cython.longlong], DwordGlobalZeroTestEvidence8616] = {}

    for index, insn in enumerate(summaries):
        mnemonic = insn.mnemonic.lower()
        if mnemonic == "mov" and insn.op0_kind == "reg":
            reg_name = str(insn.op0_value or "").lower()
            if insn.op1_kind == "direct_mem" and isinstance(insn.op1_value, int):
                width = int(insn.op1_size or insn.op0_size or 2)
                reg_sources[reg_name] = (int(insn.op1_value) & 0xFFFF, width, insn.address)
            else:
                # ``pop(key, None)`` on a value-typed dict compiles to a
                # NULL-unsafe result check; the membership guard keeps the
                # identical behavior without it.
                reg_sources.pop(reg_name, None)
            continue

        if mnemonic == "or" and insn.op0_kind == "reg" and insn.op1_kind == "direct_mem":
            reg_name = str(insn.op0_value or "").lower()
            prior = reg_sources.get(reg_name)
            if prior is not None and isinstance(insn.op1_value, int):
                prior_offset, prior_width, prior_address = prior
                current_offset = int(insn.op1_value) & 0xFFFF
                current_width = int(insn.op1_size or insn.op0_size or prior_width or 2)
                if prior_width == 2 and current_width == 2:
                    low_offset = min(prior_offset, current_offset)
                    high_offset = max(prior_offset, current_offset)
                    next_insn = summaries[index + 1] if index + 1 < len(summaries) else None
                    next_mnemonic = next_insn.mnemonic.lower() if next_insn is not None else ""
                    if operator.eq(((low_offset + 2) & 0xFFFF), high_offset) and next_mnemonic.startswith("j"):
                        address_by_offset = {
                            offset: address
                            for offset, address in iter((
                                (prior_offset, prior_address),
                                (current_offset, insn.address),
                            ))
                            if isinstance(address, int)
                        }
                        low_address = address_by_offset.get(low_offset)
                        high_address = address_by_offset.get(high_offset)
                        evidence_key = (low_offset, reg_name, low_address or high_address or index)
                        recovered[evidence_key] = DwordGlobalZeroTestEvidence8616(
                            base_offset=low_offset,
                            low_offset=low_offset,
                            high_offset=high_offset,
                            reg_name=reg_name,
                            low_instruction_addr=low_address,
                            high_instruction_addr=high_address,
                        )
            reg_sources.pop(reg_name, None)
            continue

        for reg_name in _written_registers_8616(insn):
            reg_sources.pop(reg_name, None)

    return tuple(recovered[key] for key in builtins.iter(sorted(recovered)))


@cython.ccall
def _replace_compare_carrier_operand_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    node: CBinaryOp,
    attr: object,
    evidence_by_reg: Mapping[str, CompareRegisterGlobalCarrierEvidence8616],
    named_by_offset: Mapping[cython.longlong, NamedGlobalEvidence8616],
    created: object,
    stats: SegmentedGlobalLoadStats8616,
) -> cython.bint:
    """Replace one compare operand with its proven global carrier expr."""
    evidence: object
    reg_name: object
    replacement: object

    original = node.lhs if attr == "lhs" else node.rhs
    reg_name = _cvariable_register_name_8616(project, original)
    if reg_name is None:
        return False
    evidence = evidence_by_reg.get(reg_name)
    if evidence is None:
        return False
    replacement = created.get((reg_name, evidence.offset))
    if replacement is None:
        replacement = _make_global_value_expr_8616(
            project,
            codegen,
            named_by_offset.get(evidence.offset & 0xFFFF),
            evidence,
        )
        created[(reg_name, evidence.offset)] = replacement
    if attr == "lhs":
        node.lhs = replacement
    else:
        node.rhs = replacement
    stats.record_compare(CompareRegisterGlobalCarrierDecision8616.MATERIALIZED)
    return True


@cython.ccall
def _compare_carrier_materialization_cfunc_8616(
    codegen: CodegenBoundary8616,
    compare_evidence: object,
    stats: SegmentedGlobalLoadStats8616,
) -> object | None:
    """Gate the materializer on evidence and a live CFunction."""
    cfunc: object

    if not compare_evidence:
        stats.record_compare(CompareRegisterGlobalCarrierDecision8616.REFUSED_NO_EVIDENCE)
        return None
    cfunc = codegen.cfunc
    if cfunc is None:
        stats.record_compare(CompareRegisterGlobalCarrierDecision8616.REFUSED_NO_CFUNC)
    return cast(object, cfunc)


@cython.ccall
def _compare_carrier_evidence_by_reg_8616(
    compare_evidence: object,
) -> object:
    """Index compare-carrier evidence by register, dropping conflicts."""
    item: object

    evidence_by_reg: dict[str, CompareRegisterGlobalCarrierEvidence8616] = {}
    for item in compare_evidence:
        if item.reg_name in evidence_by_reg and operator.ne(evidence_by_reg[item.reg_name].offset, item.offset):
            evidence_by_reg.pop(item.reg_name, None)
            continue
        evidence_by_reg[item.reg_name] = item
    return evidence_by_reg


@cython.ccall
def materialize_compare_register_global_carriers_from_evidence_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    named_evidence: object,
    compare_evidence: object,
    *,
    stats: SegmentedGlobalLoadStats8616 | None = None,
) -> cython.bint:
    """Materialize compare-register globals from already-recovered evidence."""
    cfunc: object
    attr: object
    node: object
    root: object

    if stats is None:
        stats = SegmentedGlobalLoadStats8616()
    cfunc = _compare_carrier_materialization_cfunc_8616(codegen, compare_evidence, stats)
    if cfunc is None:
        return False

    named_by_offset = {item.offset & 0xFFFF: item for item in iter(named_evidence)}
    evidence_by_reg = _compare_carrier_evidence_by_reg_8616(compare_evidence)

    created: dict[tuple[str, cython.longlong], object] = {}
    changed = False
    for root in _cfunc_roots_8616(cfunc):
        for node in _iter_c_nodes_deep_8616(root):
            if not _is_comparison_binary_op_8616(node):
                continue
            if not isinstance(node, CBinaryOp):
                continue
            for attr in ("lhs", "rhs"):
                if _replace_compare_carrier_operand_8616(
                    project, codegen, node, attr, evidence_by_reg,
                    named_by_offset, created, stats,
                ):
                    changed = True
    if compare_evidence and not changed:
        stats.record_compare(CompareRegisterGlobalCarrierDecision8616.REFUSED_NO_MATCHING_GLOBAL)
    return changed


def _collect_named_global_evidence_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    synthetic_globals: SyntheticGlobalsBoundary8616,
    *,
    cod_metadata: CodMetadataBoundary8616 = None,
) -> tuple[NamedGlobalEvidence8616, ...]:
    labels: object
    raw_entry: object
    raw_name: object
    raw_offset: object
    items: dict[cython.longlong, NamedGlobalEvidence8616] = {}
    if isinstance(synthetic_globals, dict):
        for raw_offset, raw_entry in synthetic_globals.items():
            if not isinstance(raw_offset, int) or not isinstance(raw_entry, tuple) or len(raw_entry) < 2:
                continue
            raw_name, raw_width = raw_entry[0], raw_entry[1]
            if isinstance(raw_name, str) and raw_name:
                width = int(raw_width) if isinstance(raw_width, int) and raw_width > 0 else 1
                items[raw_offset & 0xFFFF] = NamedGlobalEvidence8616(raw_offset & 0xFFFF, raw_name, width)
    # Dynamic boundary: angr project knowledge bases expose labels at runtime.
    labels = getattr(getattr(project, "kb", None), "labels", None)
    if isinstance(labels, dict):
        for raw_offset, raw_name in labels.items():
            if (
                isinstance(raw_offset, int)
                and isinstance(raw_name, str)
                and raw_name
                and (raw_offset & 0xFFFF) not in items
            ):
                items[raw_offset & 0xFFFF] = NamedGlobalEvidence8616(raw_offset & 0xFFFF, raw_name, 2)
    return tuple(items[offset] for offset in builtins.iter(sorted(items)))


@cython.ccall
def _capstone_disasm_function_code_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
) -> tuple[object, ...]:
    """Disassemble the active function through the dynamic Capstone boundary."""
    addr: object
    capstone: object
    function: object
    size: object

    function = _active_function_8616(project, codegen)
    if function is None:
        return ()
    # Dynamic boundary: angr function objects expose addr/size at runtime.
    addr = getattr(function, "addr", None)
    if not isinstance(addr, int):
        return ()
    # Dynamic boundary: angr function objects expose addr/size at runtime.
    size = getattr(function, "size", None)
    size = int(size) if isinstance(size, int) and size > 0 else 0x300
    try:
        code = bytes(project.loader.memory.load(addr, max(1, min(size, 0x300))))
    except Exception:
        return ()
    # Dynamic boundary: angr project arch exposes capstone when available.
    capstone = getattr(getattr(project, "arch", None), "capstone", None)
    if capstone is None:
        return ()
    try:
        capstone.detail = True
        return tuple(capstone.disasm(code, addr))
    except Exception:
        return ()


@cython.ccall
def _word_global_load_disp_8616(insn: object) -> int | None:
    """Return a direct word-load displacement only with complete address fields."""
    mem: object

    # Dynamic boundary: third-party Capstone instructions expose mnemonic/operands.
    if str(getattr(insn, "mnemonic", "")).lower() != "mov":
        return None
    operands = _capstone_operands_8616(insn)
    if len(operands) < 2:
        return None
    dst = _capstone_operand_view_8616(operands[0])
    src = _capstone_operand_view_8616(operands[1])
    if operator.ne(dst.kind, X86_OP_REG) or operator.ne(src.kind, X86_OP_MEM):
        return None
    if src.size != 2:
        return None
    mem = src.memory
    if mem is None:
        return None
    if operator.ne(mem.base, X86_REG_INVALID) or operator.ne(mem.index, X86_REG_INVALID):
        return None
    disp = mem.displacement
    if isinstance(disp, int) and disp >= 0:
        return disp & 0xFFFF
    return None


@cython.ccall
def _direct_word_global_load_offsets_8616(project: ProjectBoundary8616, codegen: CodegenBoundary8616) -> tuple[cython.longlong, ...]:
    """Find direct word global loads from a dynamic boundary: third-party Capstone metadata."""
    disp: object
    insn: object

    insns = _capstone_disasm_function_code_8616(project, codegen)
    offsets: set[cython.longlong] = set()
    for insn in insns:
        disp = _word_global_load_disp_8616(insn)
        if disp is not None:
            offsets.add(disp)
    return tuple(sorted(offsets))


_COD_INDEXED_GLOBAL_REF_RE_8616 = re.compile(
    r"\b(?P<width>BYTE|WORD|DWORD)\s+PTR\s+_?(?P<name>[A-Za-z_$?@][\w$?@]*)"
    r"\[(?P<bracket>[^\]]*)\]",
    re.IGNORECASE,
)
_COD_INDEXED_GLOBAL_DISP_RE_8616 = re.compile(r"(?P<disp>[+-](?:0x[0-9A-Fa-f]+|[0-9A-Fa-f]+H|\d+))", re.IGNORECASE)
_COD_DIRECT_GLOBAL_REF_RE_8616 = re.compile(
    r"\b(?P<width>BYTE|WORD|DWORD)\s+PTR\s+_?(?P<name>[A-Za-z_$?@][\w$?@]*)"
    r"(?P<disp>[+-](?:0x[0-9A-Fa-f]+|[0-9A-Fa-f]+H|\d+))?\b(?!\s*\[)",
    re.IGNORECASE,
)
_COD_OFFSET_GLOBAL_REF_RE_8616 = re.compile(
    r"\bOFFSET\s+(?:(?:DGROUP|GROUP):)?_?(?P<name>[A-Za-z_$?@][\w$?@]*)"
    r"(?P<disp>[+-](?:0x[0-9A-Fa-f]+|[0-9A-Fa-f]+H|\d+))?\b",
    re.IGNORECASE,
)


@cython.ccall
def _cod_indexed_global_refs_8616(cod_metadata: CodMetadataBoundary8616) -> tuple[tuple[str, cython.longlong, cython.longlong], ...]:
    """Return indexed global references from a dynamic boundary: optional third-party COD metadata."""
    name: object
    relative_disp: object
    width: object
    ref: object

    refs: list[tuple[str, cython.longlong, cython.longlong]] = []
    for ref in tuple(getattr(cod_metadata, "global_refs", ()) or ()):
        if not bool(getattr(ref, "indexed", False)):
            continue
        name = getattr(ref, "name", None)
        relative_disp = getattr(ref, "relative_disp", None)
        width = getattr(ref, "width", None)
        if not isinstance(name, str) or not isinstance(relative_disp, int) or not isinstance(width, int):
            continue
        refs.append((name, relative_disp, width))
    return tuple(refs)


@cython.ccall
def _collect_direct_global_symbol_refs_8616(
    cod_metadata: CodMetadataBoundary8616,
    summaries: object,
) -> tuple[DirectGlobalSymbolRef8616, ...]:
    _width: object
    actual_width: object
    cod_width: object
    insn: object
    name: object
    offset: object
    rel_disp: object
    cod_refs = _cod_direct_global_refs_8616(cod_metadata)
    binary_refs: list[tuple[cython.longlong, cython.longlong]] = []
    for insn in summaries:
        if insn.op0_kind == "direct_mem" and isinstance(insn.op0_value, int):
            binary_refs.append((int(insn.op0_value) & 0xFFFF, int(insn.op0_size or 2)))
        if insn.op1_kind == "direct_mem" and isinstance(insn.op1_value, int):
            binary_refs.append((int(insn.op1_value) & 0xFFFF, int(insn.op1_size or 2)))
    if not cod_refs or operator.ne(len(cod_refs), len(binary_refs)):
        _seg_global_debug_log_8616(
            "[seg-global-direct] refused cod_refs=%d binary_refs=%d",
            len(cod_refs),
            len(binary_refs),
        )
        return ()
    max_by_name: dict[str, cython.longlong] = {}
    for name, rel_disp, _width in cod_refs:
        max_by_name[name] = max(max_by_name.get(name, 0), int(rel_disp))
    refs: list[DirectGlobalSymbolRef8616] = []
    for (offset, actual_width), (name, rel_disp, cod_width) in zip(binary_refs, cod_refs, strict=False):
        width = int(actual_width or cod_width or 2)
        refs.append(
            DirectGlobalSymbolRef8616(
                offset=offset & 0xFFFF,
                name=name,
                relative_disp=int(rel_disp),
                width=width,
                max_relative_disp=max_by_name.get(name, int(rel_disp)),
            )
        )
    return tuple(refs)


def _direct_memory_read_operands_8616(
    insn: CapstoneInstructionView8616,
) -> object:
    """Return memory operands proven read by decoded access metadata.

    Synthetic and legacy Capstone wrappers may omit access metadata. Preserve
    the historically proven MOV-source case for those wrappers only.
    """

    proven = tuple(
        operand
        for operand in iter(insn.operands)
        if operator.eq(operand.kind, X86_OP_MEM)
        and operand.memory is not None
        and isinstance(operand.access, int)
        and bool(operand.access & CS_AC_READ)
    )
    if proven:
        return proven
    if (
        operator.eq(insn.instruction_id, X86_INS_MOV)
        and len(insn.operands) == 2
        and all(operand.access is None for operand in iter(insn.operands))
    ):
        source = insn.operands[1]
        if operator.eq(source.kind, X86_OP_MEM) and source.memory is not None:
            return (source,)
    return ()


def _recover_direct_segmented_global_load_evidence_uncached_8616(
    project: object,
    function: object,
) -> tuple[DirectSegmentedGlobalLoadEvidence8616, ...]:
    """Recover direct DS/ES loads from one decoded binary surface.

    This evidence intentionally does not assign a source-level symbol. It only
    preserves the architectural segment, offset, width, and instruction
    identity that are explicit in the binary.
    """
    memory: object
    space: object
    block: object
    source: object
    wrapper: object

    if project is None or function is None:
        return ()
    recovered: dict[tuple[cython.longlong, cython.longlong, MemSpace, cython.longlong], DirectSegmentedGlobalLoadEvidence8616] = {}
    for block in _direct_global_update_blocks_8616(project, function):
        for wrapper in _capstone_insns_for_direct_global_update_8616(project, block):
            insn = _capstone_instruction_view_8616(wrapper)
            for source in _direct_memory_read_operands_8616(insn):
                memory = source.memory
                if memory is None:
                    continue
                if memory.base not in {None, 0, X86_REG_INVALID} or memory.index not in {
                    None,
                    0,
                    X86_REG_INVALID,
                }:
                    continue
                if source.size not in {1, 2, 4} or not isinstance(memory.displacement, int):
                    continue
                if not isinstance(insn.address, int):
                    continue
                segment_name = _direct_stack_move_segment_name_8616(insn.raw, memory.segment)
                space = MemSpace.DS if segment_name == "ds" else MemSpace.ES if segment_name == "es" else None
                if space is None:
                    continue
                evidence = DirectSegmentedGlobalLoadEvidence8616(
                    offset=int(memory.displacement) & 0xFFFF,
                    width=int(source.size),
                    space=space,
                    ins_addr=int(insn.address),
                )
                recovered[(evidence.offset, evidence.width, evidence.space, evidence.ins_addr)] = evidence
    return tuple(sorted(tuple(recovered.values()), key=lambda item: (item.ins_addr, item.offset, item.width, item.space.value)))


@cython.ccall
def recover_direct_segmented_global_load_evidence_8616(
    project: ProjectBoundary8616,
    function: object,
) -> object:
    """Recover or reuse exact direct DS/ES load evidence."""

    if function is None:
        return ()
    return cast(
        tuple[DirectSegmentedGlobalLoadEvidence8616, ...],
        collect_function_binary_evidence_8616(
            project,
            function,
            kind=FunctionEvidenceKind8616.DIRECT_GLOBAL_LOADS,
            builder=_recover_direct_segmented_global_load_evidence_uncached_8616,
        ),
    )


@cython.ccall
def _direct_store_evidence_from_insn_8616(
    insn: CapstoneInstructionView8616,
    segment_sources: Mapping[tuple[cython.longlong, str], IRAddress],
) -> DirectSegmentedGlobalStoreEvidence8616 | None:
    """Classify one decoded insn as a direct DS/ES store, or refuse."""
    memory: object
    space: object

    if insn.instruction_id not in {X86_INS_MOV, X86_INS_ADD} or len(insn.operands) != 2:
        return None
    destination = insn.operands[0]
    memory = destination.memory
    if operator.ne(destination.kind, X86_OP_MEM) or memory is None:
        return None
    if memory.base not in {None, 0, X86_REG_INVALID} or memory.index not in {
        None,
        0,
        X86_REG_INVALID,
    }:
        return None
    if destination.size not in {1, 2, 4} or not isinstance(memory.displacement, int):
        return None
    if not isinstance(insn.address, int):
        return None
    # ADD proves the write address. Its operand is an addend, so the
    # structured assignment must retain the computed right-hand side.
    source = insn.operands[1]
    is_immediate_move = insn.instruction_id == X86_INS_MOV and source.kind == X86_OP_IMM
    segment_name = _direct_stack_move_segment_name_8616(insn.raw, memory.segment)
    space = MemSpace.DS if segment_name == "ds" else MemSpace.ES if segment_name == "es" else None
    if space is None:
        return None
    return DirectSegmentedGlobalStoreEvidence8616(
        offset=int(memory.displacement) & 0xFFFF,
        width=int(destination.size),
        space=space,
        ins_addr=int(insn.address),
        immediate_value=(
            int(source.immediate)
            if is_immediate_move and isinstance(source.immediate, int)
            else None
        ),
        segment_source=segment_sources.get((int(insn.address), space.value)),
    )


def _recover_direct_segmented_global_store_evidence_uncached_8616(
    project: object,
    function: object,
) -> tuple[DirectSegmentedGlobalStoreEvidence8616, ...]:
    """Recover direct DS/ES stores from one decoded binary surface.

    The fact deliberately carries no source-level symbol. The binary proves
    the architectural segment, offset, width, instruction identity, and an
    exact source value only for immediate operands. A direct segment-register
    memory source is retained as a typed address; other values remain the
    responsibility of the structured-C assignment.
    """
    evidence: object
    block: object
    insn: object
    item: object

    if project is None or function is None:
        return ()
    recovered: dict[tuple[cython.longlong, cython.longlong, MemSpace, cython.longlong], DirectSegmentedGlobalStoreEvidence8616] = {}
    for block in _direct_global_update_blocks_8616(project, function):
        instructions = tuple(
            _capstone_instruction_view_8616(wrapper)
            for wrapper in builtins.iter(_capstone_insns_for_direct_global_update_8616(project, block))
        )
        segment_sources = {
            (item.ins_addr, item.segment_name): item.source
            for item in builtins.iter(recover_segment_register_memory_sources_8616(
                instructions,
                register_name=_direct_stack_move_register_name_8616,
                segment_name=_direct_stack_move_segment_name_8616,
            ))
        }
        for insn in instructions:
            evidence = _direct_store_evidence_from_insn_8616(insn, segment_sources)
            if evidence is not None:
                recovered[(evidence.offset, evidence.width, evidence.space, evidence.ins_addr)] = evidence
        for item in recover_register_constant_segmented_stores_8616(
            instructions,
            register_name=_direct_stack_move_register_name_8616,
            segment_name=_direct_stack_move_segment_name_8616,
        ):
            evidence = DirectSegmentedGlobalStoreEvidence8616(
                offset=item.offset,
                width=item.width,
                space=item.space,
                ins_addr=item.ins_addr,
                immediate_value=item.immediate_value,
                segment_value=item.segment_value,
                segment_source=segment_sources.get((item.ins_addr, item.space.value)),
            )
            recovered[(evidence.offset, evidence.width, evidence.space, evidence.ins_addr)] = evidence
    return tuple(
        sorted(
            tuple(recovered.values()),
            key=lambda item: (item.ins_addr, item.offset, item.width, item.space.value),
        )
    )


@cython.ccall
def recover_direct_segmented_global_store_evidence_8616(
    project: ProjectBoundary8616,
    function: object,
) -> object:
    """Recover or reuse exact direct DS/ES store evidence."""

    if function is None:
        return ()
    return cast(
        tuple[DirectSegmentedGlobalStoreEvidence8616, ...],
        collect_function_binary_evidence_8616(
            project,
            function,
            kind=FunctionEvidenceKind8616.DIRECT_GLOBAL_STORES,
            builder=_recover_direct_segmented_global_store_evidence_uncached_8616,
        ),
    )


def _normalize_direct_segmented_global_load_evidence_8616(
    evidence: Iterable[DirectSegmentedGlobalLoadEvidence8616],
) -> object:
    """Keep exact direct-load identities only when their segment is unambiguous."""
    candidates: object
    identity: object
    item: object

    grouped: dict[tuple[cython.longlong, cython.longlong], list[DirectSegmentedGlobalLoadEvidence8616]] = {}
    for item in evidence:
        grouped.setdefault((item.offset & 0xFFFF, item.width), []).append(item)
    normalized: dict[tuple[cython.longlong, cython.longlong], DirectSegmentedGlobalLoadEvidence8616] = {}
    for identity, candidates in grouped.items():
        spaces = {item.space for item in iter(candidates)}
        if len(spaces) == 1:
            normalized[identity] = min(candidates, key=lambda item: item.ins_addr)
    return normalized


@cython.ccall
def _unambiguous_anonymous_direct_scalar_evidence_8616(
    normalized: object,
    offset: cython.longlong,
    width: cython.longlong,
) -> DirectSegmentedGlobalLoadEvidence8616 | None:
    """Return one non-overlapping exact DS scalar identity or refuse it."""
    candidate: object
    other_start: object
    other_width: object

    key = (offset & 0xFFFF, width)
    candidate = normalized.get(key)
    if candidate is None or candidate.space is not MemSpace.DS or width not in {1, 2, 4}:
        return None
    start = key[0]
    end = start + width
    if end > 0x10000:
        return None
    for (other_start, other_width) in normalized:
        if (other_start, other_width) == key:
            continue
        other_end = other_start + other_width
        if other_end > 0x10000 or max(start, other_start) < min(end, other_end):
            return None
    return candidate


@cython.ccall
def _make_direct_segmented_global_load_expr_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    evidence: DirectSegmentedGlobalLoadEvidence8616,
) -> CFunctionCall | None:
    """Materialize one anonymous direct load as an explicit segment helper."""

    return _make_direct_segmented_global_access_expr_8616(
        project,
        codegen,
        offset=evidence.offset,
        width=evidence.width,
        space=evidence.space,
        source_insn=evidence.ins_addr,
    )


@cython.ccall
def _make_direct_segmented_global_access_expr_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    *,
    offset: cython.longlong,
    width: cython.longlong,
    space: MemSpace,
    source_insn: int | None = None,
    segment_value: int | None = None,
    segment_source: IRAddress | None = None,
) -> CFunctionCall | None:
    """Materialize one anonymous direct access as an explicit segment helper."""
    helper: object
    source_expr: object

    helper = {
        1: SegmentLoadHelper8616.SEG_U8,
        2: SegmentLoadHelper8616.SEG_U16,
        4: SegmentLoadHelper8616.SEG_U32,
    }.get(width)
    if helper is None or space not in {MemSpace.DS, MemSpace.ES}:
        return None
    segment_name = space.value
    identity = SegmentedLoadIdentity8616(
        space=space,
        offset=offset & 0xFFFF,
        width=width,
        region=_codegen_function_addr_8616(codegen),
    )
    segment_expr: CExpression
    if segment_value is not None:
        segment_expr = CConstant(segment_value & 0xFFFF, SimTypeShort(False), codegen=codegen)
    elif segment_source is not None:
        source_expr = _make_direct_segmented_global_access_expr_8616(
            project,
            codegen,
            offset=segment_source.offset,
            width=segment_source.size,
            space=segment_source.space,
        )
        if source_expr is None:
            return None
        segment_expr = source_expr
    else:
        segment_expr = _make_segment_register_variable_8616(project, codegen, segment_name)
    return CFunctionCall(
        helper.helper_name,
        None,
        [
            segment_expr,
            CConstant(offset & 0xFFFF, SimTypeShort(False), codegen=codegen),
        ],
        codegen=codegen,
        tags=segmented_load_tags_8616(
            identity,
            existing={
                "inertia_x86_16_runtime_segment_helper": helper.helper_name,
                **(
                    {"inertia_source_instruction_addrs": (source_insn,)}
                    if isinstance(source_insn, int)
                    else {}
                ),
            },
        ),
    )


@cython.ccall
def _synthetic_symbol_refs_for_entry_8616(
    raw_offset: object,
    raw_entry: object,
    direct_operands: object,
) -> object:
    """Emit symbol refs for one synthetic global against binary operands."""
    operand_offset: object
    operand_width: object

    if not isinstance(raw_offset, int) or not isinstance(raw_entry, tuple) or len(raw_entry) < 2:
        return []
    raw_name, raw_width = raw_entry[0], raw_entry[1]
    if not isinstance(raw_name, str) or not raw_name:
        return []
    width = int(raw_width) if isinstance(raw_width, int) and raw_width > 0 else 2
    offset = raw_offset & 0xFFFF
    refs: list[DirectGlobalSymbolRef8616] = []
    for operand_offset, operand_width in sorted(direct_operands):
        relative_disp = (operand_offset - offset) & 0xFFFF
        if relative_disp >= width or relative_disp + operand_width > width:
            continue
        refs.append(
            DirectGlobalSymbolRef8616(
                offset=operand_offset,
                name=raw_name,
                relative_disp=relative_disp,
                width=operand_width,
                max_relative_disp=max(0, width - operand_width),
            )
        )
    return refs


@cython.ccall
def _collect_synthetic_direct_global_symbol_refs_8616(
    synthetic_globals: SyntheticGlobalsBoundary8616,
    summaries: object,
) -> tuple[DirectGlobalSymbolRef8616, ...]:
    insn: object
    kind: object
    raw_entry: object
    raw_offset: object
    size: object
    value: object
    if not isinstance(synthetic_globals, dict):
        return ()
    direct_operands: set[tuple[cython.longlong, cython.longlong]] = set()
    for insn in summaries:
        for kind, value, size in (
            (insn.op0_kind, insn.op0_value, insn.op0_size),
            (insn.op1_kind, insn.op1_value, insn.op1_size),
        ):
            if kind != "direct_mem" or not isinstance(value, int):
                continue
            width = int(size or 0)
            if width > 0:
                direct_operands.add((value & 0xFFFF, width))
    refs: list[DirectGlobalSymbolRef8616] = []
    for raw_offset, raw_entry in synthetic_globals.items():
        refs.extend(
            _synthetic_symbol_refs_for_entry_8616(raw_offset, raw_entry, direct_operands)
        )
    return tuple(refs)


@cython.ccall
def _collect_direct_global_update_evidence_8616(
    summaries: object,
) -> tuple[DirectGlobalUpdateEvidence8616, ...]:
    delta: object
    insn: object
    updates: list[DirectGlobalUpdateEvidence8616] = []
    for insn in summaries:
        if insn.op0_kind != "direct_mem" or not isinstance(insn.op0_value, int):
            continue
        width = int(insn.op0_size or 0)
        if width != 2:
            continue
        mnemonic = str(insn.mnemonic or "").lower()
        delta = None
        if mnemonic == "inc":
            delta = 1
        elif mnemonic == "dec":
            delta = -1
        elif mnemonic in {"add", "sub"} and isinstance(insn.op1_value, int):
            amount = int(insn.op1_value)
            delta = amount if mnemonic == "add" else -amount
        if delta is None or delta == 0:
            continue
        updates.append(DirectGlobalUpdateEvidence8616(insn.op0_value & 0xFFFF, width, delta))
    return tuple(dict.fromkeys(updates))


@cython.ccall
def _boolean_store_cmp_gate_8616(cmp_insn: InsnSummary8616) -> int | None:
    """Return the proven source width for the leading ``cmp``."""

    if str(cmp_insn.mnemonic or "").lower() != "cmp":
        return None
    if cmp_insn.op0_kind != "direct_mem" or not isinstance(cmp_insn.op0_value, int):
        return None
    if cmp_insn.op1_kind != "imm" or not isinstance(cmp_insn.op1_value, int):
        return None
    source_width = int(cmp_insn.op0_size or 0)
    return source_width if source_width == 2 else None


@cython.ccall
def _boolean_store_carrier_reg_8616(
    sbb_insn: InsnSummary8616,
    neg_insn: InsnSummary8616,
) -> object | None:
    """Return the shared carrier register across ``sbb r,r`` + ``neg r``."""

    if str(sbb_insn.mnemonic or "").lower() != "sbb":
        return None
    if sbb_insn.op0_kind != "reg" or sbb_insn.op1_kind != "reg" or operator.ne(sbb_insn.op0_value, sbb_insn.op1_value):
        return None
    carrier_reg = sbb_insn.op0_value
    if str(neg_insn.mnemonic or "").lower() != "neg":
        return None
    if neg_insn.op0_kind != "reg" or operator.ne(neg_insn.op0_value, carrier_reg):
        return None
    return carrier_reg


@cython.ccall
def _boolean_store_window_evidence_8616(
    cmp_insn: InsnSummary8616,
    sbb_insn: InsnSummary8616,
    neg_insn: InsnSummary8616,
    mov_insn: InsnSummary8616,
) -> DirectGlobalBooleanStoreEvidence8616 | None:
    """Match one ``cmp/sbb r,r/neg r/mov`` boolean-store window."""
    carrier_reg: object
    source_width: object

    source_width = _boolean_store_cmp_gate_8616(cmp_insn)
    if source_width is None:
        return None
    cmp_op0, cmp_op1 = cmp_insn.op0_value, cmp_insn.op1_value
    if not isinstance(cmp_op0, int) or not isinstance(cmp_op1, int):
        return None
    carrier_reg = _boolean_store_carrier_reg_8616(sbb_insn, neg_insn)
    if carrier_reg is None:
        return None
    if str(mov_insn.mnemonic or "").lower() != "mov":
        return None
    if mov_insn.op0_kind != "direct_mem" or not isinstance(mov_insn.op0_value, int):
        return None
    if mov_insn.op1_kind != "reg" or operator.ne(mov_insn.op1_value, carrier_reg):
        return None
    dest_width = int(mov_insn.op0_size or 0)
    if operator.ne(dest_width, source_width):
        return None
    return DirectGlobalBooleanStoreEvidence8616(
        source_offset=cmp_op0 & 0xFFFF,
        source_width=source_width,
        compare_value=int(cmp_op1),
        dest_offset=mov_insn.op0_value & 0xFFFF,
        dest_width=dest_width,
        store_ins_addr=mov_insn.address if isinstance(mov_insn.address, int) else None,
        compare_ins_addr=cmp_insn.address if isinstance(cmp_insn.address, int) else None,
        sbb_ins_addr=sbb_insn.address if isinstance(sbb_insn.address, int) else None,
        neg_ins_addr=neg_insn.address if isinstance(neg_insn.address, int) else None,
    )


@cython.ccall
def _collect_direct_global_boolean_store_evidence_8616(
    summaries: object,
) -> tuple[DirectGlobalBooleanStoreEvidence8616, ...]:
    evidence_item: object
    evidence: list[DirectGlobalBooleanStoreEvidence8616] = []
    for index in range(max(0, len(summaries) - 3)):
        cmp_insn = summaries[index]
        sbb_insn = summaries[index + 1]
        neg_insn = summaries[index + 2]
        mov_insn = summaries[index + 3]
        evidence_item = _boolean_store_window_evidence_8616(
            cmp_insn, sbb_insn, neg_insn, mov_insn
        )
        if evidence_item is not None:
            evidence.append(evidence_item)
    return tuple(dict.fromkeys(evidence))


def _build_direct_global_instruction_views_8616(
    project: object,
    function: object,
) -> tuple[CapstoneInstructionView8616, ...]:
    """Snapshot ordered binary instructions for direct-global consumers."""
    if project is None:
        return ()
    return tuple(
        _capstone_instruction_view_8616(insn)
        for insn in builtins.iter(_direct_global_update_ordered_insns_8616(project, function))
    )


@cython.ccall
def _direct_global_instruction_views_8616(
    project: ProjectBoundary8616,
    function: object,
) -> object:
    """Return request-cached immutable instruction views for one function."""
    return cast(
        tuple[CapstoneInstructionView8616, ...],
        collect_function_binary_evidence_8616(
            project,
            function,
            kind=FunctionEvidenceKind8616.DIRECT_GLOBAL_INSTRUCTION_VIEWS,
            builder=_build_direct_global_instruction_views_8616,
        ),
    )


def _collect_direct_global_call_return_store_evidence_8616(
    project: object,
    function: object,
    owned_summaries: object = None,
) -> tuple[DirectGlobalCallReturnStoreEvidence8616, ...]:
    """Collect direct global call-return stores, recovering only missing summaries."""
    call: object
    high: object
    item: object
    low: object
    summary: object

    if project is None or function is None:
        return ()
    views = _direct_global_instruction_views_8616(project, function)
    insns = tuple(view.raw for view in iter(views))
    evidence: list[DirectGlobalCallReturnStoreEvidence8616] = []
    callsite_addrs = tuple(
        view.address
        for view in iter(views)
        if view.instruction_id in {X86_INS_CALL, X86_INS_LCALL} and view.address is not None
    )
    summaries = {
        callsite_addr: owned_summaries[callsite_addr]
        for callsite_addr in iter(callsite_addrs)
        if owned_summaries is not None and callsite_addr in owned_summaries
    }
    missing_callsite_addrs = tuple(
        callsite_addr for callsite_addr in iter(callsite_addrs) if callsite_addr not in summaries
    )
    if missing_callsite_addrs:
        summaries.update(
            build_callsite_summary_inventory_8616(function, missing_callsite_addrs)
        )
    call_index_by_addr = {
        view.address: index
        for index, view in builtins.iter(enumerate(views))
        if view.address is not None and view.instruction_id in {X86_INS_CALL, X86_INS_LCALL}
    }
    for summary in summaries.values():
        item = _direct_global_call_return_evidence_from_summary_8616(
            project,
            views,
            call_index_by_addr,
            summary,
        )
        if item is not None:
            evidence.append(item)
    for index in range(1, len(insns) - 1):
        low_store = views[index]
        high_store = views[index + 1]
        low = _direct_global_call_return_store_operand_8616(low_store, X86_REG_AX, 2)
        high = _direct_global_call_return_store_operand_8616(high_store, X86_REG_DX, 2)
        if low is None or high is None:
            continue
        low_offset, low_width, low_ins_addr = low
        high_offset, high_width, high_ins_addr = high
        if low_width != 2 or high_width != 2 or operator.ne(((low_offset + 2) & 0xFFFF), (high_offset & 0xFFFF)):
            continue
        call = _direct_zero_arg_call_before_8616(project, insns, index)
        if call is None:
            continue
        source_call_name, source_call_target, source_call_ins_addr = call
        if not isinstance(source_call_name, str) or not source_call_name:
            continue
        evidence.append(
            DirectGlobalCallReturnStoreEvidence8616(
                offset=low_offset & 0xFFFF,
                width=4,
                source_call_name=source_call_name,
                source_call_target=source_call_target if isinstance(source_call_target, int) else None,
                source_call_ins_addr=source_call_ins_addr,
                low_store_ins_addr=low_ins_addr,
                high_store_ins_addr=high_ins_addr,
            )
        )
    return tuple(dict.fromkeys(evidence))


@cython.ccall
def _direct_global_call_return_evidence_from_summary_8616(
    project: ProjectBoundary8616,
    views: object,
    call_index_by_addr: object,
    summary: CallsiteSummary8616,
) -> DirectGlobalCallReturnStoreEvidence8616 | None:
    """Join a callsite return-store summary to its exact Capstone store identities."""
    call_index: object
    cleanup_amount: object
    destination: object
    high_store: object
    low_store: object
    target: object

    destination = summary.return_store_destination
    width = summary.return_store_width
    target = summary.target_addr
    call_index = call_index_by_addr.get(summary.callsite_addr)
    if (
        destination is None
        or destination[0] != "global"
        or width not in {1, 2, 4}
        or target is None
        or call_index is None
    ):
        return None
    store_index = call_index + 1
    if store_index >= len(views):
        return None
    cleanup_amount = _post_call_stack_cleanup_amount_8616(views[store_index])
    if cleanup_amount is not None:
        if operator.ne(summary.stack_cleanup, cleanup_amount):
            return None
        store_index += 1
    if store_index >= len(views):
        return None
    offset = destination[1] & 0xFFFF
    source_register = X86_REG_AL if width == 1 else X86_REG_AX
    low_width = 1 if width == 1 else 2
    low_store = _direct_global_call_return_store_operand_8616(
        views[store_index],
        source_register,
        low_width,
    )
    if low_store is None or operator.ne(low_store[:2], (offset, low_width)):
        return None
    high_store_ins_addr = None
    if width == 4:
        high_index = store_index + 1
        if high_index >= len(views):
            return None
        high_store = _direct_global_call_return_store_operand_8616(
            views[high_index],
            X86_REG_DX,
            2,
        )
        if high_store is None or operator.ne(high_store[:2], (((offset + 2) & 0xFFFF), 2)):
            return None
        high_store_ins_addr = high_store[2]
    source_call_name, _callee, resolved_target = _callee_name_for_direct_stack_move_8616(project, target)
    return DirectGlobalCallReturnStoreEvidence8616(
        offset=offset,
        width=width,
        source_call_name=source_call_name,
        source_call_target=resolved_target,
        source_call_ins_addr=summary.callsite_addr,
        low_store_ins_addr=low_store[2],
        high_store_ins_addr=high_store_ins_addr,
    )


@cython.ccall
def _post_call_stack_cleanup_amount_8616(view: CapstoneInstructionView8616) -> int | None:
    """Return an exact positive ``ADD SP, imm`` cleanup amount."""

    if operator.ne(view.instruction_id, X86_INS_ADD) or len(view.operands) != 2:
        return None
    destination, amount = view.operands
    if (
        operator.ne(destination.kind, X86_OP_REG)
        or operator.ne(destination.register, X86_REG_SP)
        or operator.ne(amount.kind, X86_OP_IMM)
        or amount.immediate is None
        or amount.immediate <= 0
    ):
        return None
    return amount.immediate


@cython.ccall
def _direct_global_call_return_store_operand_8616(
    insn: object,
    source_reg: cython.longlong,
    expected_width: cython.longlong,
) -> object:
    """Return one typed direct DS store from exact Capstone metadata."""
    memory: object

    view = insn if isinstance(insn, CapstoneInstructionView8616) else _capstone_instruction_view_8616(insn)
    if operator.ne(view.instruction_id, X86_INS_MOV) or len(view.operands) != 2:
        return None
    destination, source = view.operands
    if operator.ne(source.kind, X86_OP_REG) or operator.ne(source.register, source_reg):
        return None
    if operator.ne(destination.kind, X86_OP_MEM) or operator.ne(destination.size, expected_width):
        return None
    memory = destination.memory
    if memory is None:
        return None
    segment_name = _direct_stack_move_segment_name_8616(view.raw, memory.segment)
    if segment_name != "ds":
        return None
    if memory.base not in {None, 0, X86_REG_INVALID} or memory.index not in {None, 0, X86_REG_INVALID}:
        return None
    if memory.displacement is None or view.address is None:
        return None
    return memory.displacement & 0xFFFF, expected_width, view.address


def _merge_direct_global_symbol_refs_8616(
    *groups: tuple[DirectGlobalSymbolRef8616, ...],
) -> tuple[DirectGlobalSymbolRef8616, ...]:
    """Merge exact refs, preferring paired named scalars over generated names."""
    current: object
    group: object
    ref: object
    refs: dict[tuple[cython.longlong, cython.longlong], DirectGlobalSymbolRef8616] = {}
    for group in groups:
        for ref in group:
            width = int(ref.width or 0)
            if width <= 0:
                continue
            refs.setdefault((ref.offset & 0xFFFF, width), ref)
    for ref in _derive_direct_global_dword_scalar_refs_8616(tuple(refs.values())):
        key = (ref.offset & 0xFFFF, ref.width)
        current = refs.get(key)
        generated_name = f"g_{ref.offset & 0xFFFF:04X}"
        if current is None or (
            operator.eq(_sanitize_identifier_8616(current.name).casefold(), generated_name.casefold())
            and operator.ne(_sanitize_identifier_8616(ref.name).casefold(), generated_name.casefold())
        ):
            refs[key] = ref
    return tuple(refs[key] for key in builtins.iter(sorted(refs)))


@cython.ccall
def _derive_direct_global_dword_scalar_refs_8616(
    refs: object,
) -> tuple[DirectGlobalSymbolRef8616, ...]:
    high_ref: object
    ref: object
    by_name_rel: dict[tuple[str, cython.longlong, cython.longlong], DirectGlobalSymbolRef8616] = {}
    for ref in refs:
        by_name_rel[(_sanitize_identifier_8616(ref.name), int(ref.relative_disp), int(ref.width))] = ref

    derived: list[DirectGlobalSymbolRef8616] = []
    for ref in refs:
        if int(ref.width) != 2 or int(ref.relative_disp) != 0 or int(ref.max_relative_disp) != 2:
            continue
        name = _sanitize_identifier_8616(ref.name)
        high_ref = by_name_rel.get((name, 2, 2))
        if high_ref is None:
            continue
        if operator.ne(((ref.offset + 2) & 0xFFFF), (high_ref.offset & 0xFFFF)):
            continue
        derived.append(
            DirectGlobalSymbolRef8616(
                offset=ref.offset & 0xFFFF,
                name=ref.name,
                relative_disp=0,
                width=4,
                max_relative_disp=0,
            )
        )
    return tuple(dict.fromkeys(derived))


@cython.ccall
def _insn_immediate_operand_8616(insn: InsnSummary8616) -> object:
    """Return ``(immediate, size)`` when an insn carries an immediate operand."""

    if insn.op0_kind == "imm" and isinstance(insn.op0_value, int):
        return int(insn.op0_value), insn.op0_size
    if insn.op1_kind == "imm" and isinstance(insn.op1_value, int):
        return int(insn.op1_value), insn.op1_size
    return None


def _collect_global_address_symbol_refs_8616(
    cod_metadata: CodMetadataBoundary8616,
    summaries: object,
) -> tuple[DirectGlobalSymbolRef8616, ...]:
    immediate_operand: object
    insn: object
    ref: object
    width: object
    cod_refs = _cod_offset_global_ref_records_8616(cod_metadata)
    if not cod_refs:
        return ()
    delta = _cod_to_summary_address_delta_8616(cod_metadata, summaries)
    by_addr: dict[cython.longlong, list[CodOffsetGlobalRef8616]] = {}
    max_by_name: dict[str, cython.longlong] = {}
    for ref in cod_refs:
        by_addr.setdefault((ref.ins_addr + delta) & 0xFFFF, []).append(ref)
        max_by_name[ref.name] = max(max_by_name.get(ref.name, 0), int(ref.relative_disp))

    refs: list[DirectGlobalSymbolRef8616] = []
    debug_imm_addrs: list[cython.longlong] = []
    for insn in summaries:
        if not isinstance(insn.address, int):
            continue
        if insn.op0_kind == "imm" or insn.op1_kind == "imm":
            debug_imm_addrs.append(insn.address & 0xFFFF)
        symbol_refs = _lookup_cod_address_refs_8616(by_addr, insn, slop=8)
        if not symbol_refs:
            continue
        immediate_operand = _insn_immediate_operand_8616(insn)
        if immediate_operand is None:
            continue
        immediate, immediate_size = immediate_operand
        for ref in symbol_refs:
            for width in _offset_symbol_candidate_widths_8616(immediate_size):
                refs.append(
                    DirectGlobalSymbolRef8616(
                        offset=immediate & 0xFFFF,
                        name=ref.name,
                        relative_disp=int(ref.relative_disp),
                        width=width,
                        max_relative_disp=max_by_name.get(ref.name, int(ref.relative_disp)),
                    )
                )
    _seg_global_debug_log_8616(
        "[seg-global-offset] cod_refs=%s imm_addrs=%s materialized_refs=%d",
        tuple(hex((ref.ins_addr + delta) & 0xFFFF) for ref in iter(cod_refs)),
        tuple(hex(addr) for addr in iter(debug_imm_addrs[:12])),
        len(refs),
    )
    return tuple(refs)


def _collect_global_address_literal_evidence_8616(
    cod_metadata: CodMetadataBoundary8616,
    summaries: object,
) -> tuple[GlobalAddressLiteralEvidence8616, ...]:
    """Associate optional literals only with their exact rebased instruction."""
    immediate_operand: object
    insn: object
    ref: object
    cod_refs = tuple(ref for ref in builtins.iter(_cod_offset_global_ref_records_8616(cod_metadata)) if ref.literal is not None)
    if not cod_refs:
        return ()
    delta = _cod_to_summary_address_delta_8616(cod_metadata, summaries)
    by_addr: dict[cython.longlong, list[CodOffsetGlobalRef8616]] = {}
    for ref in cod_refs:
        by_addr.setdefault((ref.ins_addr + delta) & 0xFFFF, []).append(ref)

    evidence: list[GlobalAddressLiteralEvidence8616] = []
    for insn in summaries:
        if not isinstance(insn.address, int):
            continue
        # Nearby instructions may load unrelated pointers, even with the same opcode.
        literal_refs = _lookup_cod_address_refs_8616(by_addr, insn, slop=0)
        if not literal_refs:
            continue
        immediate_operand = _insn_immediate_operand_8616(insn)
        if immediate_operand is None:
            continue
        immediate, _immediate_size = immediate_operand
        for ref in literal_refs:
            if ref.literal is not None:
                evidence.append(GlobalAddressLiteralEvidence8616(immediate & 0xFFFF, ref.literal))
    return tuple(dict.fromkeys(evidence))


@cython.ccall
def _cod_direct_global_refs_8616(cod_metadata: CodMetadataBoundary8616) -> tuple[tuple[str, cython.longlong, cython.longlong], ...]:
    """Return direct global references from a dynamic boundary: optional third-party COD metadata."""
    name: object
    relative_disp: object
    width: object
    ref: object

    refs: list[tuple[str, cython.longlong, cython.longlong]] = []
    for ref in tuple(getattr(cod_metadata, "global_refs", ()) or ()):
        if bool(getattr(ref, "indexed", False)):
            continue
        name = getattr(ref, "name", None)
        relative_disp = getattr(ref, "relative_disp", None)
        width = getattr(ref, "width", None)
        if not isinstance(name, str) or not isinstance(relative_disp, int) or not isinstance(width, int):
            continue
        refs.append((name, relative_disp, width))
    return tuple(refs)


def _lookup_cod_address_refs_8616(
    by_addr: object,
    insn: InsnSummary8616,
    *,
    slop: cython.longlong = 3,
) -> object:
    exact: object
    if not isinstance(insn.address, int):
        return []
    normalized = insn.address & 0xFFFF
    exact = by_addr.get(normalized)
    if exact:
        exact = [ref for ref in iter(exact) if _summary_matches_cod_offset_opcode_8616(insn, ref.opcode)]
    if exact:
        return exact
    nearby: list[CodOffsetGlobalRef8616] = []
    for delta in range(-slop, slop + 1):
        if delta == 0:
            continue
        nearby.extend(
            ref
            for ref in builtins.iter(by_addr.get((normalized + delta) & 0xFFFF, ()))
            if _summary_matches_cod_offset_opcode_8616(insn, ref.opcode)
        )
    return nearby if len(nearby) == 1 else []


@cython.ccall
def _summary_matches_cod_offset_opcode_8616(insn: InsnSummary8616, opcode: object) -> cython.bint:
    if opcode is None:
        return True
    mnemonic = insn.mnemonic.lower()
    if 0xB8 <= opcode <= 0xBF:
        return bool(mnemonic == "mov" and (insn.op0_kind == "imm" or insn.op1_kind == "imm"))
    if opcode == 0x68:
        return bool(mnemonic == "push" and (insn.op0_kind == "imm" or insn.op1_kind == "imm"))
    return True


def _cod_offset_global_refs_8616(cod_metadata: CodMetadataBoundary8616) -> tuple[tuple[cython.longlong, str, cython.longlong], ...]:
    return tuple((ref.ins_addr, ref.name, ref.relative_disp) for ref in builtins.iter(_cod_offset_global_ref_records_8616(cod_metadata)))


@cython.ccall
def _cod_offset_global_ref_records_8616(cod_metadata: CodMetadataBoundary8616) -> tuple[CodOffsetGlobalRef8616, ...]:
    """Return offset global refs from a dynamic boundary: optional third-party COD metadata."""
    instruction_bytes: object
    literal: object
    name: object
    offset: object
    relative_disp: object
    ref: object

    records: list[CodOffsetGlobalRef8616] = []
    for ref in tuple(getattr(cod_metadata, "global_address_refs", ()) or ()):
        offset = getattr(ref, "offset", None)
        name = getattr(ref, "name", None)
        relative_disp = getattr(ref, "relative_disp", None)
        if not isinstance(offset, int) or not isinstance(name, str) or not isinstance(relative_disp, int):
            continue
        instruction_bytes = getattr(ref, "instruction_bytes", None)
        opcode = int(instruction_bytes[0]) if isinstance(instruction_bytes, bytes) and instruction_bytes else None
        literal = getattr(ref, "string_literal", None)
        records.append(
            CodOffsetGlobalRef8616(
                ins_addr=offset,
                name=name,
                relative_disp=relative_disp,
                opcode=opcode,
                literal=literal if isinstance(literal, str) else None,
            )
        )
    return tuple(records)


@cython.ccall
def _cod_offset_global_literal_refs_8616(cod_metadata: CodMetadataBoundary8616) -> tuple[tuple[cython.longlong, str], ...]:
    """Return literal global refs from a dynamic boundary: optional third-party COD metadata."""
    literal: object
    offset: object
    ref: object

    refs: list[tuple[cython.longlong, str]] = []
    for ref in tuple(getattr(cod_metadata, "global_address_refs", ()) or ()):
        offset = getattr(ref, "offset", None)
        literal = getattr(ref, "string_literal", None)
        if not isinstance(offset, int) or not isinstance(literal, str):
            continue
        refs.append((offset, literal))
    return tuple(refs)


@cython.ccall
def _cod_instruction_offsets_8616(cod_metadata: CodMetadataBoundary8616) -> tuple[cython.longlong, ...]:
    """Return instruction offsets from a dynamic boundary: optional third-party COD metadata."""
    offset: object

    offsets: list[cython.longlong] = []
    for offset in tuple(getattr(cod_metadata, "instruction_offsets", ()) or ()):
        if isinstance(offset, int):
            offsets.append(offset)
    return tuple(offsets)


def _cod_to_summary_address_delta_8616(cod_metadata: CodMetadataBoundary8616, summaries: object) -> cython.longlong:
    cod_offsets = _cod_instruction_offsets_8616(cod_metadata)
    summary_addrs = tuple(insn.address for insn in iter(summaries) if isinstance(insn.address, int))
    if not cod_offsets or not summary_addrs:
        return 0
    return (summary_addrs[0] - cod_offsets[0]) & 0xFFFF


@cython.ccall
def _offset_symbol_candidate_widths_8616(operand_size: int | None) -> tuple[cython.longlong, ...]:
    # OFFSET operands prove the global base address, not the element width.  Seed
    # the primitive widths used by segmented pointer lowering; the actual access
    # width is still selected by the binary scale or helper width.
    if operand_size == 1:
        return (1,)
    if operand_size == 4:
        return (1, 2, 4)
    return (1, 2)


@cython.ccall
def _parse_cod_global_disp_8616(text: object) -> cython.longlong:
    if not text:
        return 0
    sign = -1 if text[0] == "-" else 1
    body = text[1:]
    if body.lower().startswith("0x"):
        value = int(body, 16)
    elif body.upper().endswith("H"):
        value = int(body[:-1], 16)
    else:
        value = int(body, 10)
    return sign * value


@cython.ccall
def _match_indexed_offset_expr_8616(
    node: object,
    width: cython.longlong,
    *,
    copies: object = None,
) -> object:
    base: object
    scaled: object
    maybe_base: object
    maybe_index: object
    if not isinstance(node, CBinaryOp) or node.op != "Add":
        return None
    for maybe_base, maybe_index in ((node.lhs, node.rhs), (node.rhs, node.lhs)):
        base = _constant_int_8616(maybe_base)
        if base is None:
            continue
        scaled = _match_scaled_index_expr_8616(_resolve_copy_8616(maybe_index, copies), width, copies=copies)
        if scaled is not None:
            return base, scaled
    return None


@cython.ccall
def _match_indexed_offset_expr_for_evidence_8616(
    node: object,
    evidence_by_base: object,
    *,
    copies: object = None,
) -> object:
    matched: object
    _base_offset: object
    width: object
    for _base_offset, width in sorted(evidence_by_base):
        matched = _match_indexed_offset_expr_8616(node, width, copies=copies)
        if matched is not None:
            base_offset, index_expr = matched
            if (base_offset & 0xFFFF, width) in evidence_by_base:
                return base_offset, width, index_expr
    return None


@cython.ccall
def _match_indexed_pointer_expr_8616(
    node: object,
    width: cython.longlong,
    *,
    copies: object = None,
) -> object:
    base: object
    scaled: object
    maybe_base: object
    maybe_index: object
    node = _unwrap_codegen_expr_8616(node)
    if not isinstance(node, CBinaryOp) or node.op != "Add":
        return None
    for maybe_base, maybe_index in ((node.lhs, node.rhs), (node.rhs, node.lhs)):
        base = _memory_reference_addr_8616(maybe_base)
        if base is None:
            continue
        scaled = _match_scaled_index_expr_8616(_resolve_copy_8616(maybe_index, copies), width, copies=copies)
        if scaled is not None:
            return base, scaled
    return None


@cython.ccall
def _match_indexed_pointer_expr_with_stride_8616(
    node: object,
    *,
    copies: object = None,
) -> object:
    base: object
    scaled: object
    maybe_base: object
    maybe_index: object
    node = _unwrap_codegen_expr_8616(node)
    if not isinstance(node, CBinaryOp) or node.op != "Add":
        return None
    for maybe_base, maybe_index in ((node.lhs, node.rhs), (node.rhs, node.lhs)):
        base = _memory_reference_addr_8616(maybe_base)
        if base is None:
            continue
        scaled = _match_scaled_index_expr_with_stride_8616(_resolve_copy_8616(maybe_index, copies), copies=copies)
        if scaled is not None:
            stride, index_expr = scaled
            return base, stride, index_expr
    return None


@cython.ccall
def _match_indexed_offset_expr_with_stride_8616(
    node: object,
    *,
    copies: object = None,
) -> object:
    base: object
    scaled: object
    maybe_base: object
    maybe_index: object
    if not isinstance(node, CBinaryOp) or node.op != "Add":
        return None
    for maybe_base, maybe_index in ((node.lhs, node.rhs), (node.rhs, node.lhs)):
        base = _constant_int_8616(maybe_base)
        if base is None:
            continue
        scaled = _match_scaled_index_expr_with_stride_8616(_resolve_copy_8616(maybe_index, copies), copies=copies)
        if scaled is not None:
            stride, index_expr = scaled
            return base, stride, index_expr
    return None


@cython.ccall
def _match_segmented_indexed_offset_expr_8616(
    node: object,
    width: cython.longlong,
    *,
    copies: object = None,
) -> object:
    """Match a proven segment-relative ``base + index * width`` offset."""
    base: object
    scaled: object
    maybe_base: object
    maybe_index: object
    node = _unwrap_codegen_expr_8616(node)
    if not isinstance(node, CBinaryOp) or node.op != "Add":
        return None
    for maybe_base, maybe_index in ((node.lhs, node.rhs), (node.rhs, node.lhs)):
        base = _constant_int_8616(maybe_base)
        scaled = _match_scaled_index_expr_8616(
            _resolve_copy_8616(maybe_index, copies),
            width,
            copies=copies,
        )
        if base is not None and scaled is not None:
            return base & 0xFFFF, scaled
    return None


@cython.ccall
def _match_byte_store_lvalue_8616(
    node: object,
    *,
    project: ProjectBoundary8616 | None = None,
    codegen: CodegenBoundary8616 | None = None,
    copies: object = None,
    evidence_by_base: object = None,
    runtime_context: RuntimeSegmentAccessContext8616 | None = None,
) -> object:
    matched: object
    offset_expr: object
    node = _unwrap_codegen_expr_8616(node)
    memory_helper = memory_pointer_helper_8616(node)
    if memory_helper is MemoryPointerHelper8616.MEM_U8:
        if not isinstance(node, CFunctionCall):
            return None
        args = tuple(node.args or ())
        if len(args) == 1:
            matched = _match_indexed_pointer_expr_8616(args[0], 2, copies=copies)
            if matched is not None:
                return matched
            if evidence_by_base is not None:
                return _match_indexed_global_byte_address_8616(
                    args[0],
                    evidence_by_base,
                    copies=copies,
                )
        return None
    if project is not None and codegen is not None and evidence_by_base is not None:
        offset_expr = runtime_segment_access_offset_expr_8616(
            project,
            codegen,
            node,
            expected_space=MemSpace.DS,
            width=1,
            context=runtime_context,
        )
        if offset_expr is not None:
            matched = _match_segmented_indexed_offset_expr_8616(
                offset_expr,
                2,
                copies=copies,
            )
            if matched is not None:
                return matched
            return _match_indexed_global_byte_address_8616(
                offset_expr,
                evidence_by_base,
                copies=copies,
            )
    if not isinstance(node, CUnaryOp) or node.op != "Dereference":
        return None
    return _match_indexed_pointer_expr_8616(node.operand, 2, copies=copies)


@cython.ccall
def _match_indexed_byte_address_add_8616(
    node: CBinaryOp,
    evidence_by_base: object,
    copies: object,
) -> object:
    """Fold a ``address + disp`` pair into the indexed byte identity."""
    disp: object
    matched: object
    maybe_address: object
    maybe_disp: object

    for maybe_address, maybe_disp in ((node.lhs, node.rhs), (node.rhs, node.lhs)):
        disp = _constant_int_8616(maybe_disp)
        if disp is None:
            continue
        matched = _match_indexed_global_byte_address_8616(
            maybe_address,
            evidence_by_base,
            copies=copies,
        )
        if matched is not None:
            base_offset, index_expr = matched
            return (base_offset + disp) & 0xFFFF, index_expr
    return None


@cython.ccall
def _indexed_byte_base_from_evidence_8616(
    base_addr: cython.longlong,
    indexed_name: object,
    evidence_by_base: object,
) -> int | None:
    """Resolve the byte base for a named indexed identity, or refuse."""
    candidate_base: object
    item: object
    width: object

    for (candidate_base, width), item in sorted(tuple(evidence_by_base.items())):
        if width != 2 or item.relative_disp != 0:
            continue
        if operator.ne(candidate_base, (item.base_offset & 0xFFFF)):
            continue
        if operator.ne(_sanitize_identifier_8616(item.name), indexed_name):
            continue
        if operator.ne((item.base_offset & 0xFFFF), (base_addr & 0xFFFF)):
            continue
        return item.base_offset & 0xFFFF
    return None


@cython.ccall
def _match_indexed_global_byte_address_8616(
    node: object,
    evidence_by_base: object,
    *,
    copies: object = None,
) -> object:
    """Match a byte address formed from an already-typed indexed global."""
    exact_byte: object
    indexed_name: object
    proven_base: object

    node = _unwrap_codegen_expr_8616(node)
    if isinstance(node, CBinaryOp) and node.op == "Add":
        return _match_indexed_byte_address_add_8616(node, evidence_by_base, copies)
    if isinstance(node, CUnaryOp) and node.op in {"Reference", "AddressOf"}:
        node = node.operand
        node = _unwrap_codegen_expr_8616(node)
    if not isinstance(node, CIndexedVariable):
        return None
    indexed_name = _indexed_global_name_8616(node)
    if indexed_name is None:
        return None
    base = node.variable
    if not isinstance(base, CVariable):
        return None
    base_variable = base.variable
    if not isinstance(base_variable, SimMemoryVariable):
        return None
    base_addr = base_variable.addr
    if not isinstance(base_addr, int):
        return None
    base_size = base_variable.size
    exact_byte = evidence_by_base.get((base_addr & 0xFFFF, 1))
    if (
        isinstance(base_size, int)
        and base_size == 2
        and exact_byte is not None
        and operator.eq(_sanitize_identifier_8616(exact_byte.name), indexed_name)
    ):
        return base_addr & 0xFFFF, _resolve_copy_8616(node.index, copies)
    proven_base = _indexed_byte_base_from_evidence_8616(
        base_addr, indexed_name, evidence_by_base
    )
    if proven_base is None:
        return None
    return proven_base, _resolve_copy_8616(node.index, copies)


@cython.ccall
def _memory_reference_addr_8616(node: object) -> int | None:
    node = _unwrap_codegen_expr_8616(node)
    if isinstance(node, CUnaryOp) and node.op in {"Reference", "AddressOf"}:
        node = node.operand
        node = _unwrap_codegen_expr_8616(node)
    if not isinstance(node, CVariable):
        return None
    variable = node.variable
    if not isinstance(variable, SimMemoryVariable):
        return None
    addr = variable.addr
    return addr if isinstance(addr, int) else None


@cython.ccall
def _match_scaled_index_expr_8616(
    node: object,
    width: cython.longlong,
    *,
    copies: object = None,
) -> object | None:
    node = _resolve_copy_8616(node, copies)
    if width == 2 and isinstance(node, CBinaryOp) and node.op == "Shl" and _constant_int_8616(node.rhs) == 1:
        return _resolve_copy_8616(node.lhs, copies)
    if isinstance(node, CBinaryOp) and node.op == "Mul":
        if operator.eq(_constant_int_8616(node.lhs), width):
            return _resolve_copy_8616(node.rhs, copies)
        if operator.eq(_constant_int_8616(node.rhs), width):
            return _resolve_copy_8616(node.lhs, copies)
    return None


@cython.ccall
def _match_scaled_index_expr_with_stride_8616(
    node: object, *, copies: object = None
) -> object:
    lhs_const: object
    rhs_const: object
    shift: object
    node = _resolve_copy_8616(node, copies)
    if isinstance(node, CBinaryOp) and node.op == "Shl":
        shift = _constant_int_8616(node.rhs)
        if shift is not None and 0 <= shift <= 4:
            return 1 << shift, node.lhs
    if isinstance(node, CBinaryOp) and node.op == "Mul":
        lhs_const = _constant_int_8616(node.lhs)
        if lhs_const is not None and lhs_const > 0:
            return lhs_const, node.rhs
        rhs_const = _constant_int_8616(node.rhs)
        if rhs_const is not None and rhs_const > 0:
            return rhs_const, node.lhs
    return None


@cython.ccall
def _make_indexed_global_byte_field_expr_from_reference_8616(
    codegen: object,
    address_expr: object,
    byte_offset: cython.longlong,
    index_expr: object,
    evidence_by_base: object,
) -> object | None:
    """Use a typed indexed-global address as proof for a byte field load."""
    byte_evidence: object
    indexed: object

    indexed = _typed_indexed_global_address_operand_8616(address_expr)
    if indexed is None:
        return None
    base = indexed.variable
    if not isinstance(base, CVariable):
        return None
    storage = base.variable
    if not isinstance(storage, SimMemoryVariable):
        return None
    base_addr = storage.addr
    storage_size = storage.size
    storage_name = storage.name
    if not isinstance(base_addr, int) or not isinstance(storage_size, int) or storage_size != 2:
        return None
    if not isinstance(storage_name, str):
        return None
    field_disp = (int(byte_offset) - base_addr) & 0xFFFF
    if field_disp >= storage_size:
        return None
    byte_evidence = evidence_by_base.get((int(byte_offset) & 0xFFFF, 1))
    if byte_evidence is None or operator.ne(_sanitize_identifier_8616(byte_evidence.name), _sanitize_identifier_8616(storage_name)):
        return None
    element_item = IndexedSegmentedGlobalEvidence8616(
        base_offset=base_addr & 0xFFFF,
        name=storage_name,
        relative_disp=0,
        width=storage_size,
        aggregate_type_name=byte_evidence.aggregate_type_name,
    )
    return _make_indexed_global_byte_field_expr_8616(
        codegen,
        element_item,
        index_expr,
        field_disp,
        evidence_by_base,
    )


@cython.ccall
def _typed_indexed_global_address_operand_8616(address_expr: object) -> CIndexedVariable | None:
    """Extract the indexed global operand from a typed address expression."""
    indexed: object
    maybe_address: object

    node = address_expr
    node = _unwrap_codegen_expr_8616(node)
    if isinstance(node, CBinaryOp) and node.op == "Add":
        for maybe_address in (node.lhs, node.rhs):
            indexed = _typed_indexed_global_address_operand_8616(maybe_address)
            if indexed is not None:
                return indexed
        return None
    if isinstance(node, CUnaryOp) and node.op in {"Reference", "AddressOf"}:
        node = node.operand
        node = _unwrap_codegen_expr_8616(node)
    return node if isinstance(node, CIndexedVariable) else None


@cython.ccall
def _stride2_byte_element_expr_8616(
    codegen: object,
    evidence_by_base: object,
    element_base: cython.longlong,
    word_item: IndexedSegmentedGlobalEvidence8616,
    item: IndexedSegmentedGlobalEvidence8616,
    index_expr: object,
    field_disp: cython.longlong,
) -> object | None:
    """Project one byte field out of its resolved stride-2 word item."""
    field_expr: object
    indexed: object

    element_item = IndexedSegmentedGlobalEvidence8616(
        base_offset=element_base,
        name=word_item.name,
        relative_disp=word_item.relative_disp,
        width=2,
        aggregate_type_name=(
            word_item.aggregate_type_name or item.aggregate_type_name
        ),
    )
    field_expr = _make_indexed_global_byte_field_expr_8616(
        codegen,
        element_item,
        index_expr,
        field_disp,
        evidence_by_base,
    )
    if field_expr is not None:
        return cast(object, field_expr)
    indexed = _make_indexed_global_expr_8616(codegen, element_item, index_expr)
    if indexed is not None:
        mask = CConstant(0xFF, SimTypeShort(False), codegen=codegen)
        if field_disp == 0:
            return cast(object, CBinaryOp("And", indexed, mask, codegen=codegen))
        if field_disp == 1:
            shifted = CBinaryOp(
                "Shr",
                indexed,
                CConstant(8, SimTypeShort(False), codegen=codegen),
                codegen=codegen,
            )
            return cast(object, CBinaryOp("And", shifted, mask, codegen=codegen))
    return None


@cython.ccall
def _indexed_helper_load_expr_8616(
    codegen: object,
    load_width: cython.longlong,
    address_expr: object,
) -> object:
    """Build the untyped pointer-helper load expression for one address."""

    return cast(
        object,
        CFunctionCall(
            _memory_pointer_helper_name_for_width_8616(load_width),
            None,
            [address_expr],
            codegen=codegen,
        ),
    )


@cython.ccall
def _stride2_word_item_8616(
    evidence_by_base: object,
    element_base: cython.longlong,
    item: IndexedSegmentedGlobalEvidence8616,
    low_item: object,
    high_item: object,
    field_disp: cython.longlong,
    address_expr: object,
) -> tuple[IndexedSegmentedGlobalEvidence8616 | None, cython.bint]:
    """Resolve the enclosing word item for a stride-2 byte load.

    Returns ``(word_item, needs_fallback)`` — the fallback flag tells the
    caller to emit the untyped pointer-helper load instead.
    """
    adjacent_word: object

    if low_item is not None and high_item is not None and operator.eq(low_item.name, high_item.name):
        return (
            IndexedSegmentedGlobalEvidence8616(
                base_offset=element_base,
                name=low_item.name,
                relative_disp=low_item.relative_disp - (low_item.relative_disp % 2),
                width=2,
                aggregate_type_name=item.aggregate_type_name,
            ),
            False,
        )
    if low_item is None:
        return None, True
    adjacent_word = evidence_by_base.get(((element_base + 2) & 0xFFFF, 2))
    if adjacent_word is not None and operator.eq(_sanitize_identifier_8616(
        adjacent_word.name
    ), _sanitize_identifier_8616(low_item.name)):
        return (
            IndexedSegmentedGlobalEvidence8616(
                base_offset=element_base,
                name=low_item.name,
                relative_disp=low_item.relative_disp - field_disp,
                width=2,
                aggregate_type_name=item.aggregate_type_name,
            ),
            False,
        )
    if (
        isinstance(address_expr, CUnaryOp)
        and address_expr.op == "Reference"
        and isinstance(address_expr.operand, CIndexedVariable)
    ):
        indexed_variable = address_expr.operand.variable
        indexed_storage = indexed_variable.variable if isinstance(indexed_variable, CVariable) else None
        indexed_size = indexed_storage.size if isinstance(indexed_storage, SimMemoryVariable) else None
        if (
            isinstance(indexed_storage, SimMemoryVariable)
            and isinstance(indexed_size, int)
            and indexed_size == 2
            and operator.eq(_sanitize_identifier_8616(low_item.name), _sanitize_identifier_8616(indexed_storage.name or ""))
        ):
            return (
                IndexedSegmentedGlobalEvidence8616(
                    base_offset=element_base,
                    name=low_item.name,
                    relative_disp=low_item.relative_disp - field_disp,
                    width=2,
                    aggregate_type_name=item.aggregate_type_name,
                ),
                False,
            )
    return None, True


@cython.ccall
def _make_indexed_global_value_from_stride_evidence_8616(
    codegen: object,
    evidence_by_base: object,
    base_offset: cython.longlong,
    stride: cython.longlong,
    index_expr: object,
    load_width: cython.longlong,
) -> object | None:
    """Build an indexed global value from stride and exact byte evidence."""
    address_expr: object
    element_expr: object
    helper_name: object

    if stride <= 0 or load_width <= 0 or load_width > stride:
        return None
    address_expr = _make_indexed_global_address_from_stride_evidence_8616(
        codegen,
        evidence_by_base,
        base_offset,
        stride,
        index_expr,
    )
    if address_expr is None:
        return None
    if load_width == stride and isinstance(address_expr, CUnaryOp) and address_expr.op == "Reference":
        return cast(object, address_expr.operand)
    if stride == 2 and load_width == 1:
        element_expr = _stride2_load_element_expr_8616(
            codegen,
            evidence_by_base,
            base_offset,
            index_expr,
            address_expr,
            load_width,
        )
        if element_expr is not None:
            return element_expr
    helper_name = _memory_pointer_helper_name_for_width_8616(load_width)
    if helper_name is None:
        return None
    return cast(object, CFunctionCall(helper_name, None, [address_expr], codegen=codegen))


@cython.ccall
def _stride2_load_element_expr_8616(
    codegen: object,
    evidence_by_base: object,
    base_offset: cython.longlong,
    index_expr: object,
    address_expr: object,
    load_width: cython.longlong,
) -> object | None:
    """Resolve one stride-2 byte element load through exact byte-pair evidence."""
    high_item: object
    item: object
    low_item: object
    word_item: object
    item = _indexed_evidence_for_base_stride_8616(evidence_by_base, base_offset, 2)
    if item is None:
        return None
    field_disp = item.relative_disp % 2
    element_base = (item.base_offset - field_disp) & 0xFFFF
    word_item = item if int(item.width or 0) == 2 else evidence_by_base.get((element_base, 2))
    if word_item is None:
        low_item = evidence_by_base.get((element_base, 1))
        high_item = evidence_by_base.get(((element_base + 1) & 0xFFFF, 1))
        word_item, needs_fallback = _stride2_word_item_8616(
            evidence_by_base,
            element_base,
            item,
            low_item,
            high_item,
            field_disp,
            address_expr,
        )
        if needs_fallback:
            return _indexed_helper_load_expr_8616(codegen, load_width, address_expr)
    if word_item is None:
        return None
    return _stride2_byte_element_expr_8616(
        codegen,
        evidence_by_base,
        element_base,
        word_item,
        item,
        index_expr,
        field_disp,
    )


def _make_direct_global_address_from_evidence_8616(
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    offset: cython.longlong,
) -> object | None:
    """Build a typed address for an exact global object backed by evidence."""

    normalized_offset = offset & 0xFFFF
    candidates = [
        item
        for (candidate_offset, width), item in builtins.iter(evidence_by_base.items())
        if candidate_offset == normalized_offset and width > 0
    ]
    if not candidates:
        return None
    item = max(candidates, key=lambda candidate: candidate.width)
    indexed = _make_indexed_global_value_expr_8616(
        codegen,
        item,
        CConstant(0, SimTypeShort(False), codegen=codegen),
        evidence_by_base,
        allow_unregistered_for_address=True,
    )
    if not isinstance(indexed, CExpression):
        return None
    return cast(object, CUnaryOp("Reference", indexed, codegen=codegen))


@cython.ccall
def _make_indexed_global_address_from_stride_evidence_8616(
    codegen: CodegenBoundary8616,
    evidence_by_base: object,
    base_offset: cython.longlong,
    stride: cython.longlong,
    index_expr: object,
) -> object | None:
    """Build an indexed global address while preserving proven element types."""
    indexed: object
    item: object

    item = _indexed_evidence_for_base_stride_8616(evidence_by_base, base_offset, stride)
    if item is None:
        return None
    field_disp = item.relative_disp % stride
    element_item = IndexedSegmentedGlobalEvidence8616(
        base_offset=(item.base_offset - field_disp) & 0xFFFF,
        name=item.name,
        relative_disp=item.relative_disp - field_disp,
        width=stride,
        aggregate_type_name=item.aggregate_type_name,
    )
    if field_disp == 0:
        indexed = _make_indexed_global_value_expr_8616(
            codegen,
            element_item,
            index_expr,
            evidence_by_base,
            allow_unregistered_for_address=True,
        )
    else:
        indexed = _make_indexed_global_expr_8616(codegen, element_item, index_expr)
    if indexed is None:
        return None
    if not isinstance(indexed, CExpression):
        return None
    address_expr = CUnaryOp("Reference", indexed, codegen=codegen)
    if field_disp == 0:
        return cast(object, address_expr)
    return cast(
        object,
        CBinaryOp(
            "Add",
            address_expr,
            CConstant(field_disp, SimTypeShort(False), codegen=codegen),
            codegen=codegen,
        ),
    )


def _indexed_evidence_for_base_stride_8616(
    evidence_by_base: object,
    base_offset: cython.longlong,
    stride: cython.longlong,
) -> IndexedSegmentedGlobalEvidence8616 | None:
    """Select the strongest indexed-global evidence for an offset/stride pair."""
    direct: object

    normalized_base = base_offset & 0xFFFF
    direct = evidence_by_base.get((normalized_base, stride))
    field_candidates = [
        item
        for (candidate_base, width), item in builtins.iter(evidence_by_base.items())
        if candidate_base == normalized_base
        and 0 < width <= stride
        and int(item.relative_disp) > 0
        and int(item.relative_disp) % stride == 0
        and (direct is None or operator.eq(_sanitize_identifier_8616(item.name), _sanitize_identifier_8616(direct.name)))
    ]
    if field_candidates:
        field = max(field_candidates, key=lambda item: (int(item.relative_disp), int(item.width or 0)))
        if direct is None or int(direct.relative_disp) == 0:
            return IndexedSegmentedGlobalEvidence8616(
                base_offset=field.base_offset,
                name=field.name,
                relative_disp=field.relative_disp,
                width=stride,
                aggregate_type_name=field.aggregate_type_name,
            )
    if direct is not None:
        return direct
    candidates = [
        item
        for (candidate_base, width), item in builtins.iter(evidence_by_base.items())
        if candidate_base == normalized_base and 0 < width <= stride
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda item: item.width)


@cython.ccall
def _indexed_evidence_from_direct_symbol_refs_8616(
    refs: object,
) -> tuple[IndexedSegmentedGlobalEvidence8616, ...]:
    ref: object
    evidence: list[IndexedSegmentedGlobalEvidence8616] = []
    for ref in refs:
        width = int(ref.width or 2)
        if width <= 0:
            continue
        evidence.append(
            IndexedSegmentedGlobalEvidence8616(
                base_offset=ref.offset & 0xFFFF,
                name=ref.name,
                relative_disp=int(ref.relative_disp),
                width=width,
            )
        )
    return tuple(evidence)


@cython.ccall
def _merge_indexed_global_evidence_8616(
    primary: object,
    fallback: object,
) -> tuple[IndexedSegmentedGlobalEvidence8616, ...]:
    item: object
    merged: dict[tuple[cython.longlong, cython.longlong, str], IndexedSegmentedGlobalEvidence8616] = {}
    for item in tuple(fallback) + tuple(primary):
        key = (
            item.base_offset & 0xFFFF,
            int(item.width or 0),
            str(item.name),
        )
        merged[key] = item
    return tuple(merged.values())


@cython.ccall
def _normalize_sidecar_free_indexed_evidence_name_8616(
    item: IndexedSegmentedGlobalEvidence8616,
) -> object:
    """Return canonical sidecar-free evidence name for an indexed global object."""

    sanitized = _sanitize_identifier_8616(item.name)
    if re.fullmatch(r"g_[0-9A-Fa-f]{4,5}", sanitized):
        return sanitized
    return ""


@cython.ccall
def _signed_16bit_delta_8616(lhs: cython.longlong, rhs: cython.longlong) -> cython.longlong:
    """Return the signed 16-bit ``lhs - rhs`` displacement."""

    return ((lhs - rhs + 0x8000) & 0xFFFF) - 0x8000


@cython.ccall
def _copy_affinity_fact_fields_8616(fact: IndexedSegmentedGlobalStoreEvidence8616) -> cython.bint:
    """Return whether a store fact carries an aligned affine copy shape."""

    return bool(
        fact.source_base_offset is not None
        and fact.source_width is not None
        and fact.source_index_stack_offset is not None
        and fact.source_index_shift is not None
        and operator.eq(fact.source_width, int(fact.width or 0))
        and operator.eq(fact.index_stack_offset, fact.source_index_stack_offset)
        and operator.eq(fact.index_shift, fact.source_index_shift)
        and isinstance(fact.source_base_offset, int)
    )


@cython.ccall
def _indexed_copy_affinity_source_to_dest_8616(
    store_evidence: object,
    evidence_by_key: Mapping[tuple[cython.longlong, cython.longlong], IndexedSegmentedGlobalEvidence8616],
) -> object:
    """Map sidecar-free source keys to their adjacent destination keys."""
    destination: object
    existing_destination_key: object
    source: object
    fact: object

    source_to_dest: dict[tuple[cython.longlong, cython.longlong], tuple[cython.longlong, cython.longlong]] = {}
    for fact in store_evidence:
        width = int(fact.width or 0)
        if width <= 0:
            continue
        source_base = fact.source_base_offset
        if not _copy_affinity_fact_fields_8616(fact) or not isinstance(source_base, int):
            continue
        source = evidence_by_key.get((source_base & 0xFFFF, width))
        destination = evidence_by_key.get((fact.base_offset & 0xFFFF, width))
        if source is None or destination is None:
            continue
        source_name = _normalize_sidecar_free_indexed_evidence_name_8616(source)
        destination_name = _normalize_sidecar_free_indexed_evidence_name_8616(destination)
        if not source_name or not destination_name:
            continue
        if operator.ne(_signed_16bit_delta_8616(fact.base_offset, source_base), width):
            continue
        source_key = (source_base & 0xFFFF, width)
        destination_key = (fact.base_offset & 0xFFFF, width)
        existing_destination_key = source_to_dest.get(source_key)
        if existing_destination_key is not None and operator.ne(existing_destination_key, destination_key):
            del source_to_dest[source_key]
            continue
        source_to_dest[source_key] = destination_key
    return source_to_dest


@cython.ccall
def _rename_sources_to_canonical_destinations_8616(
    evidence: object,
    evidence_by_key: Mapping[tuple[cython.longlong, cython.longlong], IndexedSegmentedGlobalEvidence8616],
    source_to_dest: Mapping[tuple[cython.longlong, cython.longlong], tuple[cython.longlong, cython.longlong]],
) -> tuple[IndexedSegmentedGlobalEvidence8616, ...]:
    """Rename sidecar-free source items onto their canonical destination."""
    canonical: object
    canonical_key: object
    item: object

    updated: list[IndexedSegmentedGlobalEvidence8616] = []
    for item in evidence:
        width = int(item.width or 0)
        name = item.name
        relative_disp = int(item.relative_disp)
        canonical_key = source_to_dest.get((item.base_offset & 0xFFFF, width))
        if canonical_key is not None:
            canonical = evidence_by_key.get(canonical_key)
            if canonical is not None:
                name = canonical.name
                canonical_base = canonical_key[0]
                relative_disp = int(item.relative_disp + _signed_16bit_delta_8616(item.base_offset, canonical_base))
        updated.append(
            IndexedSegmentedGlobalEvidence8616(
                base_offset=item.base_offset,
                name=name,
                relative_disp=relative_disp,
                width=item.width,
            )
        )
    dedup: dict[tuple[cython.longlong, cython.longlong, str], IndexedSegmentedGlobalEvidence8616] = {}
    for item in updated:
        key = (
            item.base_offset & 0xFFFF,
            int(item.width or 0),
            str(_sanitize_identifier_8616(item.name)),
        )
        dedup[key] = item
    return tuple(dedup.values())


def _unify_sidecar_free_indexed_evidence_8616(
    primary: object,
    fallback: object,
    store_evidence: object,
) -> object:
    """Unify sidecar-free indexed identities from exact indexed copy/store affinity."""

    def _signed_16bit_delta_8616(lhs: cython.longlong, rhs: cython.longlong) -> cython.longlong:
        return ((lhs - rhs + 0x8000) & 0xFFFF) - 0x8000

    evidence = _merge_indexed_global_evidence_8616(primary, fallback)
    evidence_by_key = {
        (item.base_offset & 0xFFFF, int(item.width or 0)): item for item in iter(evidence)
    }
    source_to_dest = _indexed_copy_affinity_source_to_dest_8616(
        store_evidence, evidence_by_key
    )
    if not source_to_dest:
        return evidence
    return _rename_sources_to_canonical_destinations_8616(
        evidence, evidence_by_key, source_to_dest
    )


@cython.ccall
def _augment_indexed_evidence_with_project_layouts_8616(
    evidence: object,
    layout_evidence: GlobalObjectLayoutEvidence8616,
) -> tuple[IndexedSegmentedGlobalEvidence8616, ...]:
    """Add field views only for exact project-proven aggregate identities."""
    layout: object
    canonical: object
    canonical_base: object
    field_offset: object
    item: object

    augmented: list[IndexedSegmentedGlobalEvidence8616] = []
    matched_layouts: dict[
        cython.longlong, tuple[IndexedSegmentedGlobalEvidence8616, GlobalObjectLayout8616]
    ] = {}
    layouts_by_base = {layout.address.offset & 0xFFFF: layout for layout in iter(layout_evidence.layouts)}
    for item in evidence:
        width = int(item.width or 0)
        canonical_base = (int(item.base_offset) - int(item.relative_disp)) & 0xFFFF
        layout = layouts_by_base.get(canonical_base)
        matches_layout = layout is not None and (
            operator.eq(width, layout.element_width)
            or (width == 1 and int(item.relative_disp) in layout.field_offsets)
        )
        if layout is not None and matches_layout:
            item = replace(
                item,
                aggregate_type_name=f"g_{layout.family_base_offset:04X}",
            )
            matched_layouts[canonical_base] = (item, layout)
        augmented.append(item)
    for canonical_base, (canonical, layout) in matched_layouts.items():
        for field_offset in layout.field_offsets:
            augmented.append(
                IndexedSegmentedGlobalEvidence8616(
                    base_offset=(canonical_base + field_offset) & 0xFFFF,
                    name=canonical.name,
                    relative_disp=field_offset,
                    width=1,
                    aggregate_type_name=canonical.aggregate_type_name,
                )
            )
    return tuple(dict.fromkeys(augmented))


@cython.ccall
def _memory_pointer_helper_name_for_width_8616(width: cython.longlong) -> object:
    helper: object
    for helper in MemoryPointerHelper8616:
        if operator.eq(helper.width, width):
            helper_name = helper.helper_name
            return helper_name if isinstance(helper_name, str) else None
    return None


@cython.ccall
def _word_source_for_byte_pair_store_8616(
    high_rhs: object,
    low_rhs: object,
    copies: object,
) -> object | None:
    if not isinstance(high_rhs, CBinaryOp) or high_rhs.op != "Shr" or _constant_int_8616(high_rhs.rhs) != 8:
        return None
    high_source = _resolve_copy_8616(high_rhs.lhs, copies)
    if _same_word_store_source_8616(high_source, low_rhs):
        return low_rhs
    low_source = _resolve_copy_8616(low_rhs, copies)
    if _same_word_store_source_8616(high_source, low_source):
        return low_source
    if _low_byte_source_is_artifact_8616(low_rhs, copies) and _word_store_source_is_safe_8616(high_source):
        return high_source
    return None


@cython.ccall
def _word_store_source_is_safe_8616(node: object) -> cython.bint:
    if isinstance(node, (CVariable, CFunctionCall, CIndexedVariable)):
        return True
    return isinstance(node, CBinaryOp) and node.op in {"Add", "Sub", "Mul", "Mull", "Mod", "Shl", "Shr", "And", "Or"}


@cython.ccall
def _low_byte_source_is_artifact_8616(node: object, copies: object) -> cython.bint:
    key: object
    if not isinstance(node, CVariable):
        return False
    key = _cvariable_key_8616(node)
    if key is not None and key in copies:
        return False
    variable = node.variable
    if isinstance(variable, SimStackVariable):
        return bool(variable.base == "bp" and variable.offset == 0)
    if isinstance(variable, SimMemoryVariable):
        return False
    return bool(isinstance(variable, SimRegisterVariable))


@cython.ccall
def _high_byte_source_key_8616(high_rhs: object) -> object:
    if not isinstance(high_rhs, CBinaryOp) or high_rhs.op != "Shr":
        return None
    return _cvariable_key_8616(high_rhs.lhs)


@cython.ccall
def _debug_resolved_source_8616(high_rhs: object, copies: object) -> object:
    if not isinstance(high_rhs, CBinaryOp) or high_rhs.op != "Shr":
        return "not_shr"
    return _debug_source_8616(_resolve_copy_8616(high_rhs.lhs, copies))


@cython.ccall
def _debug_source_8616(node: object) -> object:
    key: object
    key = _cvariable_key_8616(node)
    return f"{type(node).__name__}:{key}" if key is not None else type(node).__name__


def _same_word_store_source_8616(lhs: object, rhs: object) -> cython.bint:
    lhs_key: object
    if _same_c_expression_8616(lhs, rhs):
        return True
    if isinstance(lhs, CFunctionCall) and isinstance(rhs, CFunctionCall):
        # Dynamic boundary: angr codegen call nodes expose callee metadata by runtime surface.
        lhs_name = lhs.callee_target
        # Dynamic boundary: angr codegen call nodes expose callee metadata by runtime surface.
        rhs_name = rhs.callee_target
        if lhs_name == rhs_name and lhs_name in {helper.helper_name for helper in iter(MemoryPointerHelper8616)}:
            lhs_args = tuple(lhs.args or ())
            rhs_args = tuple(rhs.args or ())
            return operator.eq(len(lhs_args), len(rhs_args)) and all(
                _same_c_expression_8616(lhs_arg, rhs_arg) for lhs_arg, rhs_arg in builtins.iter(zip(lhs_args, rhs_args, strict=True))
            )
    lhs_key = _cvariable_key_8616(lhs)
    rhs_key = _cvariable_key_8616(rhs)
    if lhs_key is not None and operator.eq(lhs_key, rhs_key):
        return True
    if not isinstance(lhs, CVariable) or not isinstance(rhs, CVariable):
        return False
    lvar = lhs.variable
    rvar = rhs.variable
    if not isinstance(lvar, SimStackVariable) or not isinstance(rvar, SimStackVariable):
        return False
    return bool(
        operator.eq(lvar.offset, rvar.offset)
        and operator.eq(lvar.base, rvar.base)
        and operator.eq(lvar.region, rvar.region)
    )


def _make_indexed_global_value_expr_8616(
    codegen: CodegenBoundary8616,
    evidence: IndexedSegmentedGlobalEvidence8616,
    index_expr: object,
    evidence_by_base: object,
    *,
    allow_unregistered_for_address: cython.bint = False,
) -> object | None:
    """Build an indexed value without treating subword views as aggregate proof.

    Adjacent byte accesses can be projections of one scalar word. Only an
    explicit aggregate type fact may introduce a struct element type.
    """
    declaration_ctype: object
    registered_type: object

    element_type: SimType | None = None
    declaration_ctype = None
    if int(evidence.width or 0) == 2:
        canonical_base = (int(evidence.base_offset) - int(evidence.relative_disp)) & 0xFFFF
        expected_name = _sanitize_identifier_8616(evidence.name)
        byte_field_proven = any(
            int(field_width) == 1
            and operator.eq(_sanitize_identifier_8616(field_evidence.name), expected_name)
            and operator.eq((int(field_evidence.base_offset) - int(field_evidence.relative_disp)) & 0xFFFF, canonical_base)
            and int(field_evidence.relative_disp) % 2 in {0, 1}
            for (_field_base, field_width), field_evidence in builtins.iter(evidence_by_base.items())
        )
        if evidence.aggregate_type_name is not None and byte_field_proven:
            aggregate_type_name = _sanitize_identifier_8616(evidence.aggregate_type_name)
            candidate_type = _two_byte_global_struct_type_8616(aggregate_type_name)
            candidate_type = _preferred_named_global_aggregate_type_8616(
                codegen,
                expected_name,
                candidate_type,
            )
            _record_named_global_aggregate_type_fact_8616(
                codegen,
                expected_name,
                candidate_type,
                GlobalDeclarationArrayExtent8616.UNKNOWN,
                allow_layout_equivalent_type_upgrade=evidence.aggregate_type_name is not None,
            )
            registered_type = _register_codegen_struct_type_8616(codegen, candidate_type)
            if registered_type is not None or allow_unregistered_for_address:
                element_type = candidate_type
                declaration_ctype = _two_byte_global_struct_declaration_ctype_from_type_8616(
                    candidate_type,
                    registered=registered_type is not None,
                )
    if evidence.aggregate_type_name is not None and declaration_ctype is not None:
        replace_global_declaration_spec_from_stronger_typed_evidence_8616(
            codegen,
            ctype=declaration_ctype,
            name=_sanitize_identifier_8616(evidence.name),
            array_len=GlobalDeclarationArrayExtent8616.UNKNOWN,
        )
    return _make_indexed_global_expr_8616(
        codegen,
        evidence,
        index_expr,
        element_type=element_type,
        declaration_ctype=declaration_ctype,
    )


@cython.ccall
def _make_indexed_global_expr_8616(
    codegen: CodegenBoundary8616,
    evidence: IndexedSegmentedGlobalEvidence8616,
    index_expr: object,
    *,
    element_type: SimType | None = None,
    declaration_ctype: object = None,
) -> object | None:
    width = int(evidence.width or 2)
    if width <= 0 or evidence.relative_disp % width != 0:
        return None
    base_addr = (evidence.base_offset - evidence.relative_disp) & 0xFFFF
    name = _sanitize_identifier_8616(evidence.name)
    resolved_type = (
        element_type.with_arch(codegen.project.arch)
        if element_type is not None
        else _type_for_width_8616(codegen, width)
    )
    base_var = CVariable(
        SimMemoryVariable(base_addr, width, name=name, region=_codegen_function_addr_8616(codegen)),
        variable_type=resolved_type,
        codegen=codegen,
    )
    index_adjust = evidence.relative_disp // width
    if index_adjust < 0:
        final_index = CBinaryOp(
            "Sub",
            index_expr,
            CConstant(abs(index_adjust), SimTypeShort(False), codegen=codegen),
            codegen=codegen,
        )
    elif index_adjust > 0:
        final_index = CBinaryOp(
            "Add",
            index_expr,
            CConstant(index_adjust, SimTypeShort(False), codegen=codegen),
            codegen=codegen,
        )
    else:
        final_index = index_expr
    if not isinstance(final_index, CExpression):
        return None
    record_global_declaration_spec_8616(
        codegen,
        ctype=declaration_ctype or ctype_for_global_width_8616(width),
        name=name,
        array_len=GlobalDeclarationArrayExtent8616.UNKNOWN,
    )
    return cast(
        object,
        CIndexedVariable(
            base_var,
            final_index,
            variable_type=resolved_type,
            codegen=codegen,
        ),
    )


@cython.ccall
def _make_indexed_global_byte_field_expr_8616(
    codegen: object,
    evidence: IndexedSegmentedGlobalEvidence8616,
    index_expr: object,
    field_disp: cython.longlong,
    evidence_by_base: object,
) -> CExpression | None:
    """Build a generic struct-field expression from byte subfield evidence."""
    field_evidence: object

    width = int(evidence.width or 0)
    field_offset = int(field_disp)
    if width != 2 or field_offset not in {0, 1}:
        return None
    element_physical_base = (int(evidence.base_offset) - (int(evidence.relative_disp) % width)) & 0xFFFF
    field_base = (element_physical_base + field_offset) & 0xFFFF
    field_evidence = evidence_by_base.get((field_base, 1))
    if field_evidence is None or operator.ne(_sanitize_identifier_8616(field_evidence.name), _sanitize_identifier_8616(evidence.name)):
        return None
    base_addr = (int(evidence.base_offset) - int(evidence.relative_disp)) & 0xFFFF
    name = _sanitize_identifier_8616(evidence.name)
    aggregate_type_name = _sanitize_identifier_8616(evidence.aggregate_type_name or name)
    struct_type = _two_byte_global_struct_type_8616(aggregate_type_name)
    struct_type = _preferred_named_global_aggregate_type_8616(
        codegen,
        name,
        struct_type,
    )
    _record_named_global_aggregate_type_fact_8616(
        codegen,
        name,
        struct_type,
        GlobalDeclarationArrayExtent8616.UNKNOWN,
        allow_layout_equivalent_type_upgrade=evidence.aggregate_type_name is not None,
    )
    type_registered = _register_codegen_struct_type_8616(codegen, struct_type) is not None
    cfunc = _codegen_cfunc_optional_8616(codegen)
    base_var = CVariable(
        # Dynamic boundary: angr codegen CFunction addr is optional on synthetic cfunc values.
        SimMemoryVariable(base_addr, width, name=name, region=getattr(cfunc, "addr", None)),
        variable_type=struct_type,
        codegen=codegen,
    )
    index_adjust = int(evidence.relative_disp) // width
    if index_adjust < 0:
        final_index = CBinaryOp(
            "Sub",
            index_expr,
            CConstant(abs(index_adjust), SimTypeShort(False), codegen=codegen),
            codegen=codegen,
        )
    elif index_adjust > 0:
        final_index = CBinaryOp(
            "Add",
            index_expr,
            CConstant(index_adjust, SimTypeShort(False), codegen=codegen),
            codegen=codegen,
        )
    else:
        final_index = index_expr
    if not isinstance(final_index, CExpression):
        return None
    indexed = CIndexedVariable(base_var, final_index, variable_type=struct_type, codegen=codegen)
    field_name = _two_byte_global_struct_field_name_8616(field_offset)
    declaration_ctype = _two_byte_global_struct_declaration_ctype_from_type_8616(
        struct_type,
        registered=type_registered,
    )
    if evidence.aggregate_type_name is not None:
        replace_global_declaration_spec_from_stronger_typed_evidence_8616(
            codegen,
            ctype=declaration_ctype,
            name=name,
            array_len=GlobalDeclarationArrayExtent8616.UNKNOWN,
        )
    else:
        record_global_declaration_spec_8616(
            codegen,
            ctype=declaration_ctype,
            name=name,
            array_len=GlobalDeclarationArrayExtent8616.UNKNOWN,
        )
    return CVariableField(
        indexed,
        CStructField(struct_type, field_offset, field_name, codegen=codegen),
        codegen=codegen,
    )


@cython.ccall
def _two_byte_global_struct_field_name_8616(field_offset: cython.longlong) -> str:
    """Return the deterministic field name for a proven byte offset."""

    return f"field_{int(field_offset)}"


@cython.ccall
def _two_byte_global_struct_ctype_8616(name: object) -> str:
    """Return the named C struct definition used for generic two-byte object fields."""

    tag = f"{_sanitize_identifier_8616(name)}_entry"
    return f"struct {tag} {{ unsigned char field_0; unsigned char field_1; }}"


@cython.ccall
def _two_byte_global_struct_declaration_ctype_8616(
    name: object,
    *,
    registered: cython.bint,
) -> NamedAggregateDeclarationCType8616:
    """Return typed lifecycle metadata for a proven two-byte global aggregate."""

    tag = f"{_sanitize_identifier_8616(name)}_entry"
    return NamedAggregateDeclarationCType8616(
        type_name=tag,
        inline_definition=_two_byte_global_struct_ctype_8616(name),
        registered=registered,
    )


@cython.ccall
def _two_byte_global_struct_declaration_ctype_from_type_8616(
    struct_type: SimStruct,
    *,
    registered: cython.bint,
) -> NamedAggregateDeclarationCType8616:
    """Build declaration metadata from the proven struct type identity."""

    if not _is_two_byte_global_struct_type_8616(struct_type) or not struct_type.name:
        raise PipelineHardError("invalid two-byte global struct declaration type")
    tag = _sanitize_identifier_8616(struct_type.name)
    return NamedAggregateDeclarationCType8616(
        type_name=tag,
        inline_definition=(
            f"struct {tag} {{ unsigned char field_0; unsigned char field_1; }}"
        ),
        registered=registered,
    )


@cython.ccall
def _two_byte_global_struct_typedef_8616(struct_type: SimStruct) -> str:
    """Serialize the complete typedef proven by one two-byte object type."""
    if not _is_two_byte_global_struct_type_8616(struct_type) or not struct_type.name:
        raise PipelineHardError("invalid two-byte global struct typedef")
    tag = _sanitize_identifier_8616(struct_type.name)
    return (
        f"typedef struct {tag} {{\n"
        "    char field_0;\n"
        "    char field_1;\n"
        f"}} {tag};"
    )


@cython.ccall
def _two_byte_global_struct_type_8616(name: object) -> SimStruct:
    """Return an angr struct whose name is a tag, not a rendered C specifier."""

    return SimStruct(
        OrderedDict(
            (
                (_two_byte_global_struct_field_name_8616(0), SimTypeChar(False)),
                (_two_byte_global_struct_field_name_8616(1), SimTypeChar(False)),
            )
        ),
        name=f"{_sanitize_identifier_8616(name)}_entry",
        pack=True,
    )


@cython.ccall
def _register_codegen_struct_type_8616(codegen: object, struct_type: SimStruct) -> TypeRef | None:
    """Register a recovered aggregate so angr emits its typedef before local uses.

    angr renders a local ``SimStruct`` as its bare name and emits the matching
    typedef only when that struct is present in the function type store. A
    whole-value aggregate must therefore refuse promotion when this boundary is
    unavailable; otherwise generated C contains an undefined type name.
    """
    cfunc: object

    typed_codegen = typing.cast(_CodegenTypeBoundary8616, codegen)
    try:
        cfunc = typed_codegen.cfunc
        if cfunc is None:
            return None
        registered_type = TypeRef(struct_type.name, struct_type)
        cfunc.variable_manager.types[struct_type.name] = registered_type
        typed_codegen.show_local_types = True
        record_named_type_definitions_8616(
            codegen,
            (_two_byte_global_struct_typedef_8616(struct_type),),
        )
    except AttributeError:
        # Dynamic boundary: synthetic codegen fixtures may omit angr's function
        # and variable-manager type stores.
        return None
    return registered_type


def _is_two_byte_global_struct_type_8616(candidate: object) -> typing.TypeGuard[SimStruct]:
    """Return whether a type is the binary-proven two-byte global field layout."""

    if not isinstance(candidate, SimStruct):
        return False
    fields = candidate.fields
    if operator.ne(tuple(fields), (
        _two_byte_global_struct_field_name_8616(0),
        _two_byte_global_struct_field_name_8616(1),
    )):
        return False
    return all(isinstance(field_type, SimTypeChar) for field_type in builtins.iter(fields.values()))


@cython.ccall
def _resolve_two_byte_global_struct_type_8616(candidate: object) -> SimStruct | None:
    """Resolve a direct or registered two-byte global aggregate type."""

    resolved = candidate.type if isinstance(candidate, TypeRef) else candidate
    return resolved if _is_two_byte_global_struct_type_8616(resolved) else None


@cython.ccall
def _make_direct_global_symbol_or_projection_expr_8616(
    codegen: CodegenBoundary8616,
    ref: DirectGlobalSymbolRef8616,
    width: cython.longlong,
    direct_by_offset: object,
) -> CExpression | None:
    projected: object
    scalar_ref: object
    scalar_ref = _dword_scalar_ref_for_subword_ref_8616(ref, direct_by_offset)
    if scalar_ref is not None:
        projected = _make_dword_scalar_subword_projection_expr_8616(
            codegen,
            scalar_ref,
            int(ref.relative_disp),
        )
        if projected is not None:
            return projected
    expr = _make_direct_global_symbol_expr_8616(codegen, ref, width)
    return expr if isinstance(expr, CExpression) else None


@cython.ccall
def _make_direct_global_byte_projection_expr_8616(
    codegen: CodegenBoundary8616,
    ref: DirectGlobalSymbolRef8616,
    addr: cython.longlong,
    direct_by_offset: object,
) -> CExpression | None:
    expr: object
    ref_width = int(ref.width or 0)
    if ref_width <= 1:
        return None
    byte_delta = (int(addr) - int(ref.offset)) & 0xFFFF
    if byte_delta >= ref_width:
        return None
    expr = _make_direct_global_symbol_or_projection_expr_8616(codegen, ref, ref_width, direct_by_offset)
    if expr is None:
        return None
    if byte_delta:
        expr = CBinaryOp(
            "Shr",
            expr,
            CConstant(byte_delta * 8, SimTypeShort(False), codegen=codegen),
            codegen=codegen,
        )
    return CBinaryOp(
        "And",
        expr,
        CConstant(0xFF, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )


@cython.ccall
def _dword_scalar_ref_for_subword_ref_8616(
    ref: DirectGlobalSymbolRef8616,
    direct_by_offset: object,
) -> DirectGlobalSymbolRef8616 | None:
    scalar_ref: object
    if int(ref.width or 0) != 2 or int(ref.relative_disp) not in {0, 2}:
        return None
    base_offset = (int(ref.offset) - int(ref.relative_disp)) & 0xFFFF
    scalar_ref = direct_by_offset.get((base_offset, 4))
    if scalar_ref is None:
        return None
    if operator.ne(_sanitize_identifier_8616(scalar_ref.name), _sanitize_identifier_8616(ref.name)):
        return None
    if int(scalar_ref.relative_disp) != 0 or int(scalar_ref.width or 0) != 4:
        return None
    return scalar_ref


@cython.ccall
def _make_dword_scalar_subword_projection_expr_8616(
    codegen: CodegenBoundary8616,
    scalar_ref: DirectGlobalSymbolRef8616,
    relative_disp: cython.longlong,
) -> CExpression | None:
    scalar: object
    scalar = _make_direct_global_symbol_expr_8616(codegen, scalar_ref, 4)
    if scalar is None:
        return None
    if int(relative_disp) == 0:
        return CBinaryOp(
            "And",
            scalar,
            CConstant(0xFFFF, SimTypeLong(False), codegen=codegen),
            codegen=codegen,
        )
    if int(relative_disp) == 2:
        return CBinaryOp(
            "Shr",
            scalar,
            CConstant(16, SimTypeShort(False), codegen=codegen),
            codegen=codegen,
        )
    return None


def _make_dword_scalar_indexed_subword_projection_expr_8616(
    codegen: CodegenBoundary8616,
    node: object,
    direct_by_offset: object,
    zero_test_evidence: object,
) -> CExpression | None:
    """Project a proven word index into its scalar dword storage owner."""
    ref: object
    scalar_ref: object

    if not isinstance(node, CIndexedVariable):
        return None
    variable_expr = node.variable
    if not isinstance(variable_expr, CVariable):
        return None
    variable = variable_expr.variable
    if not isinstance(variable, SimMemoryVariable):
        return None
    width = variable.size
    base_addr = variable.addr
    name = variable.name
    if not isinstance(width, int) or width != 2 or not isinstance(base_addr, int) or not isinstance(name, str):
        return None
    index_value = _constant_int_8616(node.index)
    if index_value not in {0, 1}:
        return None
    ref = direct_by_offset.get(((base_addr + (index_value * width)) & 0xFFFF, width))
    if ref is None or operator.ne(_sanitize_identifier_8616(ref.name), _sanitize_identifier_8616(name)):
        return None
    scalar_ref = _dword_scalar_ref_for_subword_ref_8616(ref, direct_by_offset)
    if scalar_ref is None:
        return None
    fallback_instruction_addrs = frozenset(
        instruction_addr
        for evidence in iter(zero_test_evidence)
        if operator.eq((evidence.base_offset & 0xFFFF), (scalar_ref.offset & 0xFFFF))
        for evidence_offset, instruction_addr in iter((
            (evidence.low_offset, evidence.low_instruction_addr),
            (evidence.high_offset, evidence.high_instruction_addr),
        ))
        if operator.eq((evidence_offset & 0xFFFF), (ref.offset & 0xFFFF))
        and isinstance(instruction_addr, int)
    )
    instruction_addrs = (
        frozenset()
        if instruction_addrs_from_node_8616(node)
        else fallback_instruction_addrs
    )
    if not may_lower_codegen_access_to_entry_ds_object_8616(
        codegen,
        node,
        instruction_addrs=instruction_addrs,
        segment_register="ds",
        offset=ref.offset,
        width=width, access_kind=SegmentAccessKind.READ,
    ):
        return None
    return _make_dword_scalar_subword_projection_expr_8616(codegen, scalar_ref, int(ref.relative_disp))


@cython.ccall
def _flatten_or_terms_8616(node: object) -> object:
    """Return all terms in a nested C AST OR expression."""

    if isinstance(node, CBinaryOp) and node.op == "Or":
        return _flatten_or_terms_8616(node.lhs) + _flatten_or_terms_8616(node.rhs)
    return (node,)


@cython.ccall
def _is_dword_scalar_low_projection_expr_8616(node: object, scalar: object) -> cython.bint:
    """Check whether an expression is the low word projection of a dword scalar."""

    return (
        isinstance(node, CBinaryOp)
        and node.op == "And"
        and _same_c_expression_8616(node.lhs, scalar)
        and _constant_int_8616(node.rhs) == 0xFFFF
    )


@cython.ccall
def _is_dword_scalar_high_projection_expr_8616(node: object, scalar: object) -> cython.bint:
    """Check whether an expression is the high word projection of a dword scalar."""

    return (
        isinstance(node, CBinaryOp)
        and node.op == "Shr"
        and _same_c_expression_8616(node.lhs, scalar)
        and _constant_int_8616(node.rhs) == 16
    )


def _materialize_direct_global_zero_test_or_expr_8616(
    codegen: object,
    node: object,
    direct_by_offset: object,
    zero_test_evidence: object,
) -> CExpression | None:
    """Replace a proven split dword OR zero-test carrier with the scalar global.

    The first lowering traversal may still expose one dirty register carrier.
    A later replay sees the same proven test as explicit low/high projections
    after its children were lowered. Both representations require the exact
    binary MOV/OR/Jcc evidence.
    """
    scalar: object
    scalar_ref: object
    evidence: object

    if not zero_test_evidence or not isinstance(node, CBinaryOp) or node.op != "Or":
        return None
    terms = _flatten_or_terms_8616(node)
    has_dirty_carrier = any(isinstance(term, CDirtyExpression) for term in iter(terms))
    debug_zero_test = os.environ.get("INERTIA_DEBUG_DWORD_ZERO_TEST") == "1"
    for evidence in zero_test_evidence:
        scalar_ref = direct_by_offset.get((int(evidence.base_offset) & 0xFFFF, 4))
        if scalar_ref is None:
            continue
        scalar = _make_direct_global_symbol_expr_8616(codegen, scalar_ref, 4)
        if scalar is None:
            continue
        has_low = any(_is_dword_scalar_low_projection_expr_8616(term, scalar) for term in iter(terms))
        has_high = any(_is_dword_scalar_high_projection_expr_8616(term, scalar) for term in iter(terms))
        if debug_zero_test and (has_low or has_high):
            log.warning(
                "[dword-zero-test] base=%#x dirty=%s low=%s high=%s terms=%r",
                evidence.base_offset,
                has_dirty_carrier,
                has_low,
                has_high,
                tuple(_debug_c_repr_8616(term) for term in iter(terms)),
            )
        if (has_low and has_high) or (has_dirty_carrier and (has_low or has_high)):
            return scalar
    return None


def _make_direct_global_symbol_expr_8616(
    codegen: CodegenBoundary8616,
    ref: DirectGlobalSymbolRef8616,
    width: cython.longlong,
) -> CExpression | None:
    width = int(width or ref.width or 2)
    if width <= 0:
        return None
    name = _sanitize_identifier_8616(ref.name)
    max_disp = int(ref.max_relative_disp)
    relative_disp = int(ref.relative_disp)
    region = _codegen_function_addr_8616(codegen)

    def tags_for(offset: cython.longlong) -> dict[str, object]:
        return {
            _NAMED_DIRECT_SCALAR_MATERIALIZED_TAG_8616: SegmentedLoadIdentity8616(
                space=MemSpace.DS,
                offset=offset & 0xFFFF,
                width=width,
                region=region,
            )
        }

    if max_disp > 0 and relative_disp % width == 0:
        base_addr = (ref.offset - relative_disp) & 0xFFFF
        array_len = max(1, (max_disp // width) + 1)
        if array_len == 1:
            _record_global_declaration_8616(codegen, width, name)
            return CVariable(
                SimMemoryVariable(base_addr, width, name=name, region=region),
                variable_type=_type_for_width_8616(codegen, width),
                codegen=codegen,
                tags=tags_for(base_addr),
            )
        record_global_declaration_spec_8616(
            codegen,
            ctype=ctype_for_global_width_8616(width),
            name=name,
            array_len=array_len,
        )
        base_var = CVariable(
            SimMemoryVariable(base_addr, width, name=name, region=region),
            variable_type=_type_for_width_8616(codegen, width),
            codegen=codegen,
            tags=tags_for(base_addr),
        )
        return CIndexedVariable(
            base_var,
            CConstant(relative_disp // width, SimTypeShort(False), codegen=codegen),
            variable_type=_type_for_width_8616(codegen, width),
            codegen=codegen,
        )
    _record_global_declaration_8616(codegen, width, name)
    return CVariable(
        SimMemoryVariable(ref.offset & 0xFFFF, width, name=name, region=region),
        variable_type=_type_for_width_8616(codegen, width),
        codegen=codegen,
        tags=tags_for(ref.offset),
    )


@cython.ccall
def _written_registers_8616(insn: InsnSummary8616) -> tuple[str, ...]:
    mnemonic = insn.mnemonic.lower()
    if insn.op0_kind != "reg":
        return ()
    if mnemonic in {"mov", "add", "sub", "xor", "or", "and", "inc", "dec", "shl", "shr", "sar", "rol", "ror"}:
        return (str(insn.op0_value or "").lower(),)
    return ()


@cython.ccall
def _is_comparison_binary_op_8616(node: object) -> cython.bint:
    return isinstance(node, CBinaryOp) and str(node.op).startswith("Cmp")


@cython.ccall
def _cvariable_register_name_8616(project: ProjectBoundary8616, node: object) -> object:
    if not isinstance(node, CVariable):
        return None
    reg_name = physical_register_name_8616(node)
    if isinstance(reg_name, str):
        return reg_name
    variable = node.variable
    raw_name = node.name or variable.name
    return raw_name.lower() if isinstance(raw_name, str) else None


@cython.ccall
def _make_global_value_expr_8616(
    project: ProjectBoundary8616,
    codegen: CodegenBoundary8616,
    named: object,
    evidence: CompareRegisterGlobalCarrierEvidence8616,
) -> object:
    width = int(evidence.width or 2)
    if named is not None and named.width >= width:
        name = _sanitize_identifier_8616(named.name)
        _record_global_declaration_8616(codegen, width, name)
        return CVariable(
            SimMemoryVariable(evidence.offset & 0xFFFF, width, name=name, region=codegen.cfunc.addr),
            variable_type=_type_for_width_8616(codegen, width),
            codegen=codegen,
        )
    helper = (
        SegmentLoadHelper8616.SEG_U8
        if width == 1
        else SegmentLoadHelper8616.SEG_U32
        if width == 4
        else SegmentLoadHelper8616.SEG_U16
    )
    identity = SegmentedLoadIdentity8616(
        space=MemSpace.DS,
        offset=evidence.offset & 0xFFFF,
        width=width,
        region=_codegen_function_addr_8616(codegen),
    )
    return CFunctionCall(
        helper.helper_name,
        None,
        [
            _make_segment_register_variable_8616(project, codegen, "ds"),
            CConstant(evidence.offset & 0xFFFF, SimTypeShort(False), codegen=codegen),
        ],
        codegen=codegen,
        tags=segmented_load_tags_8616(identity),
    )


@cython.ccall
def _make_segment_register_variable_8616(project: ProjectBoundary8616, codegen: CodegenBoundary8616, name: object) -> CVariable:
    reg_offset, reg_size = project.arch.registers[name]
    return CVariable(SimRegisterVariable(reg_offset, reg_size, name=name), codegen=codegen)


@cython.ccall
def _codegen_function_addr_8616(codegen: CodegenBoundary8616) -> int | None:
    """Return optional function addr from a dynamic boundary: angr codegen CFunction metadata."""

    return getattr(codegen.cfunc, "addr", None)


@cython.ccall
def _active_function_8616(project: ProjectBoundary8616, codegen: CodegenBoundary8616) -> object | None:
    """Use codegen's retained owner; absent metadata cannot prove a byte extent."""
    resolved: object
    from inertia.ir.vex_import import codegen_function_8616

    resolved = codegen_function_8616(project, codegen)
    return resolved[0] if resolved is not None else None


@cython.ccall
def _segment_load_helper_8616(node: object) -> SegmentLoadHelper8616 | None:
    """Return the segment load helper from a dynamic boundary: angr codegen call metadata."""
    raw_name: object
    helper: object

    raw_name = getattr(node, "callee_target", None)
    if not isinstance(raw_name, str):
        raw_name = getattr(getattr(node, "callee_func", None), "name", None)
    if not isinstance(raw_name, str):
        return None
    normalized = raw_name.strip().upper()
    for helper in SegmentLoadHelper8616:
        if operator.eq(normalized, helper.helper_name):
            return helper
    return None


@cython.ccall
def _segment_pointer_helper_8616(node: object) -> SegmentPointerHelper8616 | None:
    """Return the segment pointer helper from a dynamic boundary: angr codegen call metadata."""
    raw_name: object
    helper: object

    raw_name = getattr(node, "callee_target", None)
    if not isinstance(raw_name, str):
        raw_name = getattr(getattr(node, "callee_func", None), "name", None)
    if not isinstance(raw_name, str):
        return None
    normalized = raw_name.strip().upper()
    for helper in SegmentPointerHelper8616:
        if operator.eq(normalized, helper.helper_name):
            return helper
    return None


@cython.ccall
def _is_ds_segment_expr_8616(project: ProjectBoundary8616, node: object) -> cython.bint:
    """Require a typed DS register or the owned runtime state, independent of display names."""
    if not isinstance(node, CVariable):
        return False
    variable = node.variable
    if isinstance(variable, SimRegisterVariable):
        # Dynamic boundary: angr architecture register tables come from the project.
        return getattr(project.arch, "registers", {}).get("ds") == (variable.reg, variable.size)
    return runtime_segment_name_for_variable_8616(variable) == "ds"


@cython.ccall
def _constant_int_8616(node: object) -> int | None:
    node = _unwrap_codegen_expr_8616(node)
    return node.value if isinstance(node, CConstant) and isinstance(node.value, int) else None


@cython.ccall
def _cvariable_key_8616(node: object) -> object:
    if not isinstance(node, CVariable):
        return None
    variable = node.variable
    raw_name = node.name or variable.name
    if isinstance(raw_name, str) and raw_name:
        return _normalized_cvariable_name_8616(raw_name)
    if isinstance(variable, SimRegisterVariable):
        reg = variable.reg
        return f"reg:{reg}" if isinstance(reg, int) else None
    if isinstance(variable, SimMemoryVariable):
        addr = variable.addr
        return f"mem:{addr:x}" if isinstance(addr, int) else None
    return None


@cython.ccall
def _normalized_cvariable_name_8616(name: object) -> object:
    if name.endswith("}"):
        brace_pos = name.find("{")
        if brace_pos >= 0:
            return name[:brace_pos]
    return name


@cython.ccall
def _copy_keys_8616(node: object) -> tuple[CopyKey8616, ...]:
    key: object
    key = _cvariable_key_8616(node)
    if key is not None:
        return (key,)
    return tuple(_dirty_expr_copy_keys_8616(node))


def _dirty_expr_copy_keys_8616(node: object) -> object:
    keys = _dirty_expr_keys_8616(node)
    if not keys:
        return ()
    precise = tuple(key for key in iter(keys) if key[0] in {"varid", "idx", "name", "expr_idx"})
    if precise:
        return precise
    return tuple(key for key in iter(keys) if key[0] == "oident")


@cython.ccall
def _resolve_copy_8616(node: object, copies: object) -> object:
    """Resolve SSA-like carriers without replacing mutable storage identities."""
    replacement: object
    key: object

    if isinstance(node, CVariable) and isinstance(node.variable, SimMemoryVariable):
        return node
    if not copies:
        return node
    for key in _copy_keys_8616(node):
        replacement = copies.get(key)
        if replacement is not None:
            return replacement
    return node


@cython.ccall
def _record_assignment_copy_8616(stmt: object, copies: object) -> None:
    key: object
    if not isinstance(stmt, CAssignment):
        return
    keys = _copy_keys_8616(stmt.lhs)
    if not keys:
        return
    if _rhs_has_obvious_side_effect_8616(stmt.rhs):
        for key in keys:
            copies.pop(key, None)
        return
    for key in keys:
        copies[key] = stmt.rhs


@cython.ccall
def _rhs_has_obvious_side_effect_8616(node: object) -> cython.bint:
    """Classify side effects from a dynamic boundary: angr codegen call metadata."""
    helper_name: object
    child: object

    if isinstance(node, CFunctionCall):
        helper_name = node.callee_target
        if not isinstance(helper_name, str):
            helper_name = getattr(node.callee_func, "name", None)
        normalized = helper_name.strip().upper() if isinstance(helper_name, str) else ""
        segment_helpers = {helper.helper_name for helper in iter(SegmentLoadHelper8616)}
        memory_helpers = {helper.helper_name for helper in iter(MemoryPointerHelper8616)}
        return normalized not in segment_helpers and normalized not in memory_helpers
    for child in _iter_c_nodes_deep_8616(node):
        if child is not node and isinstance(child, CFunctionCall) and _rhs_has_obvious_side_effect_8616(child):
            return True
    return False


@cython.ccall
def _type_for_width_8616(codegen: CodegenBoundary8616, width: cython.longlong) -> SimType:
    """Return an unsigned scalar type bound to the active codegen architecture."""
    if width == 1:
        type_ = SimTypeChar(False)
    elif width == 4:
        type_ = SimTypeLong(False)
    else:
        type_ = SimTypeShort(False)
    return type_.with_arch(codegen.project.arch)


@cython.ccall
def _record_global_declaration_8616(codegen: CodegenBoundary8616, width: cython.longlong, name: object) -> None:
    record_global_declaration_spec_8616(
        codegen,
        ctype=ctype_for_global_width_8616(width),
        name=name,
        array_len=None,
    )


def _sanitize_identifier_8616(name: object) -> object:
    source = name if re.match(r"^_S\d+_[A-Za-z_]\w*$", name) is not None else name.lstrip("_")
    cleaned = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in iter(source))
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"g_{cleaned}" if cleaned else "g"
    return cleaned


@cython.ccall
def _cfunc_roots_8616(cfunc: object) -> tuple[object, ...]:
    """Return roots from a dynamic boundary: angr codegen CFunction runtime slots."""
    root: object
    attr: object

    roots: list[object] = []
    seen: set[cython.longlong] = set()
    for attr in ("body", "statements", "stmt"):
        root = getattr(cfunc, attr, None)
        if root is None or id(root) in seen:
            continue
        roots.append(root)
        seen.add(id(root))
    return tuple(roots)


@cython.ccall
def _sync_cfunc_statement_roots_8616(cfunc: object, root: object) -> None:
    if cfunc is None or root is None:
        return
    with contextlib.suppress(Exception):
        # Dynamic boundary: angr CFunction objects expose mutable root slots at runtime.
        cfunc.body = root
    with contextlib.suppress(Exception):
        # Dynamic boundary: angr CFunction objects expose mutable root slots at runtime.
        cfunc.statements = root
    with contextlib.suppress(Exception):
        # Dynamic boundary: angr CFunction objects expose mutable root slots at runtime.
        cfunc.stmt = root


@cython.ccall
def _store_stats_8616(codegen: object, stats: SegmentedGlobalLoadStats8616) -> None:
    if codegen is not None:
        codegen._inertia_segmented_global_load_stats_8616 = stats
    _seg_global_debug_log_8616(
        "[seg-global-loads] raw=%d normalized=%d classified=%d materialized=%d failures=%d no_evidence=%d no_cfunc=%d helper=%d segment=%d offset=%d cmp_raw=%d cmp_classified=%d cmp_materialized=%d direct_raw=%d direct_materialized=%d anonymous_store_raw=%d anonymous_store_normalized=%d anonymous_store_classified=%d anonymous_store_materialized=%d anonymous_store_failures=%d direct_call_return_raw=%d direct_call_return_materialized=%d direct_call_return_carrier_removed=%d indexed_store_materialized=%d indexed_store_lvalue_raw=%d indexed_store_lvalue_materialized=%d indexed_store_source_carrier_removed=%d indexed_stack_aggregate_type_promoted=%d",
        stats.raw_fact_count,
        stats.normalized_fact_count,
        stats.classified_fact_count,
        stats.materialized_count,
        stats.failure_count,
        stats.refused_no_evidence,
        stats.refused_no_cfunc,
        stats.refused_helper_mismatch,
        stats.refused_segment_mismatch,
        stats.refused_offset_mismatch,
        stats.compare_register_raw_fact_count,
        stats.compare_register_classified_count,
        stats.compare_register_materialized_count,
        stats.direct_symbol_raw_fact_count,
        stats.direct_symbol_materialized_count,
        stats.anonymous_direct_store_raw_fact_count,
        stats.anonymous_direct_store_normalized_fact_count,
        stats.anonymous_direct_store_classified_fact_count,
        stats.anonymous_direct_store_materialized_count,
        stats.anonymous_direct_store_failure_count,
        stats.direct_symbol_call_return_raw_fact_count,
        stats.direct_symbol_call_return_materialized_count,
        stats.direct_symbol_call_return_carrier_removed_count,
        stats.indexed_store_materialized_count,
        stats.indexed_store_lvalue_raw_fact_count,
        stats.indexed_store_lvalue_materialized_count,
        stats.indexed_store_source_carrier_removed_count,
        stats.indexed_stack_aggregate_type_promoted_count,
    )
