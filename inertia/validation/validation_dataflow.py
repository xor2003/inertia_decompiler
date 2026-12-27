# cython: language_level=3, infer_types=True
"""Validate structured-codegen def-use facts without repairing output.

Layer: Tail validation.
Responsibility: report whether materialized C AST reads have a proven prior
definition on every structured control-flow path.
Forbidden: semantic recovery, source/COD/assembly/rendered-C inspection, or AST
mutation. Missing proof is a validation failure and remains owned by the
earlier IR, alias, lowering, or structuring layer that lost it.

Package ownership contract (canonical inertia/validation package):
Layer: Validation.
Owns canonical equivalence checking and validation diagnostics.
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof.
"""

from __future__ import annotations

import builtins
import dataclasses
import logging
import os
import typing
from collections.abc import Mapping
from dataclasses import field, replace
from enum import StrEnum
from typing import Any, Protocol

import cython
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CBreak,
    CConstant,
    CDirtyExpression,
    CDoWhileLoop,
    CExpressionStatement,
    CFakeVariable,
    CForLoop,
    CFunctionCall,
    CGoto,
    CIfElse,
    CIndexedVariable,
    CLabel,
    CMultiStatementExpression,
    CReturn,
    CStatements,
    CSwitchCase,
    CUnaryOp,
    CVariable,
    CVariableField,
    CWhileLoop,
)
from angr.sim_type import SimType, SimTypeArray, SimTypeFixedSizeArray
from angr.sim_variable import SimRegisterVariable, SimStackVariable

from inertia.ir.machine_uninitialized_stack_reads import MachineUninitializedStackReads8616
from inertia.lowering.c_ast_utils import (
    _iter_c_node_children_8616,
    _structured_codegen_node_8616,
    _structured_slot_names_8616,
)
from inertia.lowering.physical_registers import physical_register_view_8616
from inertia.lowering.semantic_cast import CSemanticCast8616
from inertia.semantics.expression_analysis import (
    VirtualValueIdentityKind8616,
    describe_virtual_value_identity_8616,
)
from inertia.structuring.indexed_stack_ranges import IndexedStackReadProof8616

from .def_use_direct_edges import DirectFlowPlan8616, DirectFlowStatus8616, direct_flow_plan_8616
from .status_flag_preservation import PackedStatusFlagPreservationEvidence8616
from .validation_indexed_bytes import indexed_scalar_byte_view_8616
from .validation_predicates import PredicateToken8616, invert_predicate_token_8616
from .validation_stack_projection import validated_stack_projection_fact_8616

__all__ = [
    "DefUseCallOutputDefinition8616",
    "DefUseEntryStackRange8616",
    "DefUseIssue8616",
    "DefUseStorageKey8616",
    "DefUseStorageKind8616",
    "DefUseValidationReport8616",
    "StackVariableOffsetResolver8616",
    "validate_structured_def_use_8616",
]


# The node is an angr structured-codegen object.  Keep this dynamic only at
# the third-party AST boundary; mypyc cannot import a dataclass field typed as
# the builtin ``object`` in this package.
OpaqueValidationNode8616 = typing.TypeAliasType("OpaqueValidationNode8616", Any)  # noqa: UP040 - Cython cannot parse PEP 695 type statements.


class StackVariableOffsetResolver8616(Protocol):
    """Resolve one angr stack variable to its proven machine-BP offset."""

    def __call__(self, variable: SimStackVariable, /) -> int | None:
        """Return the machine-BP offset, or refuse an unresolved identity."""
        ...


class DefUseStorageKind8616(StrEnum):
    """Storage classes supported by structured def-use validation."""

    STACK_LOCAL = "stack-local"
    REGISTER_CARRIER = "register-carrier"
    SEGMENT_CARRIER = "segment-carrier"
    VIRTUAL_CARRIER = "virtual-carrier"


@dataclasses.dataclass(frozen=True, order=True, )
class DefUseStorageKey8616:
    """Stable storage identity used by the def-use validator."""

    kind: DefUseStorageKind8616
    offset: cython.longlong
    width: cython.longlong
    region: int | None = None
    ssa_id: str = ""
    definition_trackable: cython.bint = field(default=True, compare=False)
    display_name: str = field(default="", compare=False)

    def token(self) -> str:
        """Return a deterministic diagnostic token for this storage identity."""
        if self.kind is DefUseStorageKind8616.STACK_LOCAL:
            sign = "+" if self.offset >= 0 else "-"
            return f"{self.kind.value}:SS:BP{sign}0x{abs(self.offset):x}:size{self.width}"
        if self.kind is DefUseStorageKind8616.VIRTUAL_CARRIER:
            return f"{self.kind.value}:{self.ssa_id}:size{self.width}"
        prefix = f"{self.kind.value}:reg+0x{self.offset:x}:size{self.width}"
        if not self.definition_trackable:
            return f"{prefix}:ssa-unproven"
        return f"{prefix}:region0x{self.region:x}:ssa-{self.ssa_id}"


@dataclasses.dataclass(frozen=True, order=True, )
class _DefUseStorageByte8616:
    """One byte of definitely defined segmented storage."""

    kind: DefUseStorageKind8616
    offset: cython.longlong
    region: int | None
    ssa_id: str

    def token(self) -> str:
        """Return a deterministic diagnostic token for this byte."""
        if self.kind is DefUseStorageKind8616.STACK_LOCAL:
            sign = "+" if self.offset >= 0 else "-"
            return f"{self.kind.value}:SS:BP{sign}0x{abs(self.offset):x}"
        if self.kind is DefUseStorageKind8616.VIRTUAL_CARRIER:
            return f"{self.kind.value}:{self.ssa_id}:byte+0x{self.offset:x}"
        return f"{self.kind.value}:reg+0x{self.offset:x}:region0x{self.region:x}:ssa-{self.ssa_id}"


@dataclasses.dataclass(frozen=True, )
class _DefUsePredicate8616:
    """Exact structured predicate and the storage identities it evaluates."""

    token: PredicateToken8616
    dependencies: frozenset[_DefUseStorageByte8616]


@dataclasses.dataclass(frozen=True, )
class _DefUseValueRead8616:
    """One evaluated C node and its normalized storage identity."""

    node: OpaqueValidationNode8616
    storage: DefUseStorageKey8616


@cython.dataclasses.dataclass()
class _DefUseFlowState8616:
    """Definitely assigned bytes plus definitions guarded by exact predicates."""

    defined: set[_DefUseStorageByte8616]
    guarded: dict[_DefUsePredicate8616, set[_DefUseStorageByte8616]]
    falls_through: cython.bint = True

    @cython.ccall
    def copy(self) -> _DefUseFlowState8616:
        """Return an independent state for one structured control-flow path."""
        return _DefUseFlowState8616(
            defined=set(self.defined),
            guarded={predicate: set(definitions) for predicate, definitions in builtins.iter(self.guarded.items())},
            falls_through=self.falls_through,
        )


@dataclasses.dataclass(frozen=True, order=True, )
class DefUseIssue8616:
    """One structured read without a proven definition on every input path."""

    storage: DefUseStorageKey8616
    context: str

    def token(self) -> str:
        """Return a deterministic validation fingerprint for this issue."""
        return f"uninitialized-read:{self.storage.token()}:{self.context}"

    def semantic_token(self) -> str:
        """Return path-independent storage identity for semantic comparison."""
        return f"uninitialized-read:{self.storage.token()}"


@dataclasses.dataclass(frozen=True, order=True, )
class DefUseMachineRead8616:
    """One structured read of an undefined local that the machine program makes too.

    The IR owner proved that the machine reads the same frame bytes at the
    same instruction before any BP-relative store on every entry path. The
    read reproduces the program instead of introducing a new undefined read,
    so it is reported as evidence and never counted as a failure.
    """

    storage: DefUseStorageKey8616
    context: str
    instruction_addr: cython.longlong

    def token(self) -> str:
        """Return a deterministic validation fingerprint for this read."""
        return (
            f"machine-uninitialized-read:{self.storage.token()}"
            f":{self.context}@{self.instruction_addr:#x}"
        )

    def semantic_token(self) -> str:
        """Return the storage and instruction identity of the machine read."""
        return (
            f"machine-uninitialized-read:{self.storage.token()}"
            f"@{self.instruction_addr:#x}"
        )


@dataclasses.dataclass(frozen=True, order=True, )
class DefUseCallOutputDefinition8616:
    """One lowering-proven stack range defined by a specific call node."""

    base_offset: cython.longlong
    width: cython.longlong

    def storage_key(self) -> DefUseStorageKey8616:
        """Return the stack storage identity defined by the call."""
        return DefUseStorageKey8616(
            kind=DefUseStorageKind8616.STACK_LOCAL,
            offset=self.base_offset,
            width=self.width,
        )


@dataclasses.dataclass(frozen=True, order=True, )
class DefUseEntryStackRange8616:
    """One machine-BP argument range proven initialized at function entry."""

    base_offset: cython.longlong
    width: cython.longlong

    def __post_init__(self) -> None:
        """Reject locals, frame metadata, and empty argument ranges."""
        if self.base_offset < 4 or self.width <= 0:
            raise ValueError("entry stack range must be a positive-BP argument")

    def storage_key(self) -> DefUseStorageKey8616:
        """Return the validator storage identity for this argument range."""
        return DefUseStorageKey8616(
            kind=DefUseStorageKind8616.STACK_LOCAL,
            offset=self.base_offset,
            width=self.width,
        )


@dataclasses.dataclass(frozen=True, )
class DefUseValidationReport8616:
    """Closed-loop counters and issues from structured def-use validation."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    issues: tuple[DefUseIssue8616, ...] = ()
    machine_reads: tuple[DefUseMachineRead8616, ...] = ()

    @property
    def failure_count(self) -> cython.longlong:
        """Return the number of reads the machine program does not make undefined."""
        return len(self.issues)

    @property
    def passed(self) -> cython.bint:
        """Return whether every classified read has a definition or a machine counterpart."""
        return self.failure_count == 0

    def issue_tokens(self) -> tuple[str, ...]:
        """Return stable issue fingerprints for tail-validation summaries."""
        return tuple(issue.token() for issue in iter(self.issues))

    def semantic_issue_tokens(self) -> tuple[str, ...]:
        """Return issue identities without representation-specific AST paths."""
        return tuple(issue.semantic_token() for issue in iter(self.issues))

    def machine_read_tokens(self) -> tuple[str, ...]:
        """Return stable fingerprints of the undefined reads the machine program makes."""
        return tuple(read.token() for read in iter(self.machine_reads))

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-compatible closed-loop evidence report."""
        return {
            "raw_fact_count": self.raw_fact_count,
            "normalized_fact_count": self.normalized_fact_count,
            "classified_fact_count": self.classified_fact_count,
            "materialized_count": self.materialized_count,
            "failure_count": self.failure_count,
            "issues": list(self.issue_tokens()),
            "machine_reads": list(self.machine_read_tokens()),
        }


@cython.dataclasses.dataclass()
class _MutableDefUseReport8616:
    """Mutable counters used only while walking one structured AST."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    issues: list[DefUseIssue8616] = field(default_factory=list)
    machine_reads: list[DefUseMachineRead8616] = field(default_factory=list)

    @cython.ccall
    def freeze(self) -> DefUseValidationReport8616:
        """Freeze counters into the public immutable validation contract."""
        return DefUseValidationReport8616(
            raw_fact_count=self.raw_fact_count,
            normalized_fact_count=self.normalized_fact_count,
            classified_fact_count=self.classified_fact_count,
            materialized_count=self.materialized_count,
            issues=tuple(self.issues),
            machine_reads=tuple(self.machine_reads),
        )


@cython.ccall
def _stack_storage_key_8616(
    node: object,
    *,
    include_arguments: cython.bint = False,
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None = None,
) -> DefUseStorageKey8616 | None:
    """Return an exact BP-relative value view evaluated by one C variable."""
    if isinstance(node, CVariableField):
        return _field_stack_storage_key_8616(
            node,
            include_arguments=include_arguments,
            stack_variable_offset_resolver=stack_variable_offset_resolver,
        )
    if not isinstance(node, CVariable):
        return None
    if isinstance(node.type, (SimTypeArray, SimTypeFixedSizeArray)):
        # Array expressions evaluate to an address. Indexed element reads need
        # their own exact offset/range proof and are not whole-object reads.
        return None
    variable = node.unified_variable
    if not isinstance(variable, SimStackVariable):
        variable = node.variable
    if not isinstance(variable, SimStackVariable):
        return None
    offset = (
        stack_variable_offset_resolver(variable)
        if stack_variable_offset_resolver is not None
        else variable.offset
    )
    if not isinstance(offset, int) or (offset >= 0 and not include_arguments):
        return None
    storage_width = variable.size if isinstance(variable.size, int) and variable.size > 0 else 1
    width = storage_width
    try:
        type_bits = node.type.size if node.type is not None else None
    except (AttributeError, ValueError):
        type_bits = None
    if isinstance(type_bits, int) and type_bits > 0:
        width = min(storage_width, max(1, (type_bits + 7) // 8))
    name = variable.name if isinstance(variable.name, str) else ""
    return DefUseStorageKey8616(
        kind=DefUseStorageKind8616.STACK_LOCAL,
        offset=offset,
        width=width,
        display_name=name,
    )


@cython.ccall
def _field_stack_storage_key_8616(
    node: CVariableField,
    *,
    include_arguments: cython.bint,
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None,
) -> DefUseStorageKey8616 | None:
    """Return the exact byte range one non-pointer field of a stack local evaluates.

    The field is the sub-range that starts ``field_offset`` bytes above the
    local's own slot and is as wide as the field type; it must lie inside
    that slot, or the view is not exact and yields no key.
    """
    owner: DefUseStorageKey8616 | None
    field_offset: object
    width: int | None
    if node.var_is_ptr or not isinstance(node.variable, CVariable):
        return None
    owner = _stack_storage_key_8616(
        node.variable,
        include_arguments=include_arguments,
        stack_variable_offset_resolver=stack_variable_offset_resolver,
    )
    field_offset = node.field.offset
    width = _field_width_bytes_8616(node)
    if owner is None or width is None or not _exact_field_offset_8616(field_offset):
        return None
    if field_offset + width > owner.width:
        return None
    return replace(owner, offset=owner.offset + field_offset, width=width)


@cython.ccall
def _field_width_bytes_8616(node: CVariableField) -> int | None:
    """Return a field type's byte width on the target, binding an unbound type to the node's architecture."""
    type_: object
    bits: object
    type_ = node.type
    if not isinstance(type_, SimType):
        return None
    try:
        bits = type_.size
    except ValueError:
        try:
            bits = type_.with_arch(node.codegen.project.arch).size
        except (AttributeError, TypeError, ValueError):
            return None
    if not isinstance(bits, int) or bits <= 0:
        return None
    return max(1, (bits + 7) // 8)


@cython.ccall
def _exact_field_offset_8616(field_offset: object) -> typing.TypeGuard[int]:
    """Return whether a field offset is an exact non-negative byte constant."""
    return (
        isinstance(field_offset, int)
        and not isinstance(field_offset, bool)
        and field_offset >= 0
    )


@cython.ccall
def _type_width_bytes_8616(type_: object) -> int | None:
    """Return one positive byte width from an angr C type when available."""
    if not isinstance(type_, SimType):
        return None
    try:
        type_bits = type_.size
    except (AttributeError, ValueError):
        return None
    if not isinstance(type_bits, int) or type_bits <= 0:
        return None
    return max(1, (type_bits + 7) // 8)


@cython.ccall
def _indexed_array_base_8616(
    node: object,
    include_arguments: cython.bint,
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None,
) -> tuple[CVariable, SimStackVariable, int, str] | None:
    """Resolve an indexed node's stack array base, offset, and display name."""
    if not isinstance(node, CIndexedVariable):
        return None
    base = node.variable
    if not isinstance(base, CVariable) or not isinstance(
        base.type,
        (SimTypeArray, SimTypeFixedSizeArray),
    ):
        return None
    variable = base.unified_variable
    if not isinstance(variable, SimStackVariable):
        variable = base.variable
    if (
        not isinstance(variable, SimStackVariable)
        or not isinstance(variable.size, int)
        or variable.size <= 0
    ):
        return None
    offset = (
        stack_variable_offset_resolver(variable)
        if stack_variable_offset_resolver is not None
        else variable.offset
    )
    if not isinstance(offset, int) or (offset >= 0 and not include_arguments):
        return None
    name = variable.name if isinstance(variable.name, str) else ""
    return base, variable, offset, name


@cython.ccall
def _indexed_element_key_8616(
    node: CIndexedVariable,
    offset: cython.longlong,
    name: str,
    element_width: cython.longlong,
    object_width: int | None,
    variable: SimStackVariable,
    *,
    dynamic_array_as_object: cython.bint,
) -> DefUseStorageKey8616 | None:
    """Return the element-range or conservative full-object stack identity."""
    index = node.index.value if isinstance(node.index, CConstant) else None
    if isinstance(index, int) and not isinstance(index, bool):
        relative_offset = index * element_width
        if (
            index < 0
            or relative_offset < 0
            or relative_offset + element_width > (object_width or variable.size)
        ):
            if dynamic_array_as_object:
                return _untrackable_stack_key_8616(offset, object_width or variable.size, name)
            return None
        offset = offset + relative_offset
        width = element_width
    elif dynamic_array_as_object and object_width is not None:
        width = object_width
    elif dynamic_array_as_object:
        return _untrackable_stack_key_8616(offset, object_width or variable.size, name)
    else:
        return None
    return DefUseStorageKey8616(
        kind=DefUseStorageKind8616.STACK_LOCAL,
        offset=offset,
        width=width,
        display_name=name,
    )


@cython.ccall
def _indexed_object_width_8616(
    base: CVariable, element_count: object, variable: SimStackVariable
) -> int | None:
    """Return the proven full-array byte width when shape matches the slot."""
    array_element_width: object
    array_element_width = _type_width_bytes_8616(base.type.elem_type)
    return (
        array_element_width * element_count
        if array_element_width is not None
        and isinstance(element_count, int)
        and element_count > 0
        and variable.size
        in {
            array_element_width,
            array_element_width * element_count,
        }
        else None
    )


@cython.ccall
def _untrackable_stack_key_8616(offset: cython.longlong, width: cython.longlong, name: str) -> DefUseStorageKey8616:
    """Return the conservative full-object stack identity for unproven indices."""
    return DefUseStorageKey8616(
        kind=DefUseStorageKind8616.STACK_LOCAL,
        offset=offset,
        width=width,
        definition_trackable=False,
        display_name=name,
    )


@cython.ccall
@cython.locals(base_facts=object, byte_view=object, element_width=object, object_width=object, storage=object)
def _indexed_stack_storage_key_8616(
    node: object,
    *,
    dynamic_array_as_object: cython.bint,
    include_arguments: cython.bint = False,
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None = None,
) -> DefUseStorageKey8616 | None:
    """Return the exact element or conservative full-object stack identity."""
    byte_view = indexed_scalar_byte_view_8616(node)
    if byte_view is not None:
        owner, byte_index = byte_view
        storage = _stack_storage_key_8616(
            owner, include_arguments=include_arguments,
            stack_variable_offset_resolver=stack_variable_offset_resolver,
        )
        if storage is not None and byte_index < storage.width:
            return replace(storage, offset=storage.offset + byte_index, width=1)
        return None
    base_facts = _indexed_array_base_8616(node, include_arguments, stack_variable_offset_resolver)
    if base_facts is None:
        return None
    base, variable, offset, name = base_facts
    assert isinstance(node, CIndexedVariable)
    element_width = _type_width_bytes_8616(node.type)
    element_count = base.type.length
    object_width = _indexed_object_width_8616(base, element_count, variable)
    if (
        element_width is None
        and object_width is not None
        and isinstance(element_count, int)
    ):
        element_width = object_width // element_count
    if element_width is None:
        if dynamic_array_as_object:
            return _untrackable_stack_key_8616(offset, object_width or variable.size, name)
        return None
    return _indexed_element_key_8616(
        node,
        offset,
        name,
        element_width,
        object_width,
        variable,
        dynamic_array_as_object=dynamic_array_as_object,
    )


@cython.locals(identity=object, variable=object, view=object)
def _register_storage_key_8616(
    node: object,
    segment_register_offsets: frozenset[int],
) -> DefUseStorageKey8616 | None:
    """Return exact C-variable or AIL-virtual register storage identity."""
    if isinstance(node, CDirtyExpression):
        view = physical_register_view_8616(node)
        if view is None:
            return None
        identity = describe_virtual_value_identity_8616(node)
        structured_identity = (
            identity is not None
            and identity.kind is VirtualValueIdentityKind8616.VARIABLE_ID
        )
        return DefUseStorageKey8616(
            kind=(
                DefUseStorageKind8616.SEGMENT_CARRIER
                if view.reg_offset in segment_register_offsets
                else DefUseStorageKind8616.REGISTER_CARRIER
            ),
            offset=view.reg_offset,
            width=view.width,
            region=0 if structured_identity else None,
            ssa_id=(
                f"{identity.kind.value}-{identity.value}"
                if structured_identity and identity is not None
                else ""
            ),
            definition_trackable=structured_identity,
        )
    if not isinstance(node, CVariable):
        return None
    candidates = (node.unified_variable, node.variable)
    variables = tuple(candidate for candidate in iter(candidates) if isinstance(candidate, SimRegisterVariable))
    if not variables:
        return None
    variable = next(
        (
            candidate
            for candidate in iter(variables)
            if isinstance(candidate.region, int)
            and isinstance(candidate.ident, (int, str))
            and isinstance(candidate.reg, int)
            and isinstance(candidate.size, int)
            and candidate.size > 0
        ),
        variables[0],
    )
    if not isinstance(variable.reg, int) or not isinstance(variable.size, int) or variable.size <= 0:
        return None
    structured_identity = isinstance(variable.region, int) and isinstance(variable.ident, (int, str))
    ssa_id = ""
    if structured_identity:
        ssa_kind = "int" if isinstance(variable.ident, int) else "str"
        ssa_id = f"{ssa_kind}-{variable.ident}"
    name = variable.name if isinstance(variable.name, str) else ""
    return DefUseStorageKey8616(
        kind=(
            DefUseStorageKind8616.SEGMENT_CARRIER
            if variable.reg in segment_register_offsets
            else DefUseStorageKind8616.REGISTER_CARRIER
        ),
        offset=variable.reg,
        width=variable.size,
        region=variable.region if isinstance(variable.region, int) else None,
        ssa_id=ssa_id,
        definition_trackable=structured_identity,
        display_name=name,
    )


@cython.ccall
@cython.locals(
    indexed_key=object,
    projection=object,
    register_key=object,
    stack_key=object,
    virtual_identity=object,
)
def _storage_key_8616(
    node: object,
    segment_register_offsets: frozenset[int],
    *,
    dynamic_array_as_object: cython.bint = False,
    include_virtual_carriers: cython.bint = False,
    include_stack_arguments: cython.bint = False,
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None = None,
) -> DefUseStorageKey8616 | None:
    """Return one exact architectural or opt-in virtual storage identity."""
    projection = validated_stack_projection_fact_8616(node)
    if projection is not None and (projection.view_offset < 0 or include_stack_arguments):
        return DefUseStorageKey8616(
            kind=DefUseStorageKind8616.STACK_LOCAL,
            offset=projection.view_offset,
            width=projection.view_size,
        )
    indexed_key = _indexed_stack_storage_key_8616(
        node,
        dynamic_array_as_object=dynamic_array_as_object,
        include_arguments=include_stack_arguments,
        stack_variable_offset_resolver=stack_variable_offset_resolver,
    )
    if indexed_key is not None:
        return indexed_key
    stack_key = _stack_storage_key_8616(
        node,
        include_arguments=include_stack_arguments,
        stack_variable_offset_resolver=stack_variable_offset_resolver,
    )
    if stack_key is not None:
        return stack_key
    register_key = _register_storage_key_8616(node, segment_register_offsets)
    if register_key is not None:
        return register_key
    if not include_virtual_carriers:
        return None
    virtual_identity = describe_virtual_value_identity_8616(node)
    if virtual_identity is None:
        return None
    width = _type_width_bytes_8616(node.type) if isinstance(node, CDirtyExpression) else None
    return DefUseStorageKey8616(
        kind=DefUseStorageKind8616.VIRTUAL_CARRIER,
        offset=0,
        width=width or 1,
        region=0,
        ssa_id=f"{virtual_identity.kind.value}-{virtual_identity.value}",
    )


@cython.ccall
def _semantic_partial_lvalue_storage_key_8616(
    node: object,
    segment_register_offsets: frozenset[int],
    *,
    include_stack_arguments: cython.bint = False,
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None = None,
) -> DefUseStorageKey8616 | None:
    """Resolve one exact byte-addressed semantic-cast assignment target."""
    shifted: object
    storage: object
    width: object
    if not isinstance(node, CSemanticCast8616):
        return None
    width = _type_width_bytes_8616(node.dst_type)
    expression = node.expr
    byte_offset = 0
    if isinstance(expression, CVariable):
        base = expression
    else:
        shifted = _shr_byte_base_8616(expression)
        if shifted is None:
            return None
        base, byte_offset = shifted
    storage = _storage_key_8616(
        base,
        segment_register_offsets,
        include_stack_arguments=include_stack_arguments,
        stack_variable_offset_resolver=stack_variable_offset_resolver,
    )
    if width is None or storage is None or byte_offset + width > storage.width:
        return None
    return DefUseStorageKey8616(
        kind=storage.kind,
        offset=storage.offset + byte_offset,
        width=width,
        region=storage.region,
        ssa_id=storage.ssa_id,
        definition_trackable=storage.definition_trackable,
        display_name=storage.display_name,
    )


@cython.ccall
def _shr_rhs_byte_offset_8616(shift: object) -> int | None:
    """Return the byte offset for a constant byte-aligned Shr amount."""
    if not (
        isinstance(shift, CConstant)
        and isinstance(shift.value, int)
        and not isinstance(shift.value, bool)
        and shift.value >= 0
        and shift.value % 8 == 0
    ):
        return None
    return shift.value // 8


@cython.ccall
def _shr_byte_base_8616(expression: object) -> tuple[CVariable, int] | None:
    """Match ``var >> (8 * n)`` and return the base variable plus byte offset."""
    byte_offset: object
    if not (
        isinstance(expression, CBinaryOp)
        and expression.op == "Shr"
        and isinstance(expression.lhs, CVariable)
    ):
        return None
    byte_offset = _shr_rhs_byte_offset_8616(expression.rhs)
    if byte_offset is None:
        return None
    return expression.lhs, byte_offset


@cython.ccall
def _predicate_storage_key_8616(
    node: object,
    segment_register_offsets: frozenset[int],
    *,
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None = None,
) -> DefUseStorageKey8616 | None:
    """Return exact stack-argument, local, or register identity for a predicate."""
    stack_key: object
    stack_key = _stack_storage_key_8616(
        node,
        include_arguments=True,
        stack_variable_offset_resolver=stack_variable_offset_resolver,
    )
    if stack_key is not None:
        return stack_key
    return _register_storage_key_8616(node, segment_register_offsets)


@cython.ccall
@cython.locals(attr=object, child=object, value=object)
def _visit_value_node_children_8616(
    node: object, nodes: list[object], active: set[int],
    prune_multi_statement: cython.bint = False,
) -> None:
    """Visit a node's structured-codegen children with recursion guard."""
    node_id = id(node)
    active.add(node_id)
    try:
        for attr in _structured_slot_names_8616(node):
            try:
                # Dynamic third-party angr/codegen boundary.
                value = getattr(node, attr)
            except Exception:
                continue
            for child in _iter_c_node_children_8616(value, set()):
                _visit_value_node_8616(child, nodes, active, prune_multi_statement)
    finally:
        active.remove(node_id)


@cython.ccall
def _visit_value_node_8616(
    node: object, nodes: list[object], active: set[int],
    prune_multi_statement: cython.bint = False,
) -> None:
    """Collect one value-evaluated AST node and its evaluated children.

    With ``prune_multi_statement`` the walk skips
    :class:`CMultiStatementExpression` subtrees: the ordered def-use walker
    owns their reads, so the bulk collector must not double-count them.
    """
    argument: object
    if not _structured_codegen_node_8616(node):
        return
    node_id = id(node)
    if node_id in active:
        return
    if prune_multi_statement and isinstance(node, CMultiStatementExpression):
        return
    nodes.append(node)
    if validated_stack_projection_fact_8616(node) is not None:
        return
    if isinstance(node, CUnaryOp) and node.op == "Reference" and isinstance(
        node.operand, (CVariable, CVariableField)
    ):
        # Taking a variable's or a struct field's address computes the address;
        # it reads neither the stored value nor any child expression.
        return
    if isinstance(node, CVariableField) and not node.var_is_ptr and isinstance(node.variable, CVariable):
        # The field is the value read or written; its base names the object
        # and is keyed as the field's own byte range, never as a whole read.
        return
    if isinstance(node, CFunctionCall) and node.callee_func is not None:
        # angr renders and evaluates the authoritative direct callee_func;
        # callee_target is stale compatibility storage in this form.
        active.add(node_id)
        try:
            for argument in node.args:
                _visit_value_node_8616(argument, nodes, active, prune_multi_statement)
        finally:
            active.remove(node_id)
        return

    _visit_value_node_children_8616(node, nodes, active, prune_multi_statement)


@cython.ccall
def _iter_value_nodes_8616(
    root: object, prune_multi_statement: cython.bint = False,
) -> tuple[object, ...]:
    """Return value-evaluated AST nodes without treating ``&var`` as a read."""
    nodes: list[object] = []
    active: set[cython.longlong] = set()
    _visit_value_node_8616(root, nodes, active, prune_multi_statement)
    return tuple(nodes)


@cython.ccall
def _debug_value_shape_8616(node: object, depth: cython.longlong = 0) -> object:
    """Render a bounded structured value shape for opt-in diagnostics."""
    if depth >= 4:
        return type(node).__name__
    if isinstance(node, CVariable):
        return (
            "var",
            node.name,
            repr(node.variable),
        )
    if isinstance(node, CConstant):
        return ("const", node.value)
    if isinstance(node, CFakeVariable):
        return ("fake-var", node.name)
    if isinstance(node, CBinaryOp):
        return (
            "binary",
            node.op,
            _debug_value_shape_8616(node.lhs, depth + 1),
            _debug_value_shape_8616(node.rhs, depth + 1),
        )
    if isinstance(node, CUnaryOp):
        return ("unary", node.op, _debug_value_shape_8616(node.operand, depth + 1))
    return type(node).__name__


def _debug_call_reads_8616(expr: object) -> None:
    """Emit opt-in diagnostics for a CFunctionCall read node."""
    if os.environ.get("INERTIA_DEBUG_DEF_USE") != "1" or not isinstance(expr, CFunctionCall):
        return
    logging.getLogger(__name__).warning(
        "def-use call-node callee_func=%r callee_target_type=%s callee_target=%r args=%r",
        expr.callee_func,
        type(expr.callee_target).__name__,
        expr.callee_target,
        tuple(_debug_value_shape_8616(argument) for argument in iter(expr.args)),
    )


@cython.ccall
def _debug_value_read_8616(key: DefUseStorageKey8616, node: object) -> None:
    """Emit opt-in diagnostics for one collected value read."""
    if os.environ.get("INERTIA_DEBUG_DEF_USE") != "1":
        return
    logging.getLogger(__name__).warning(
        "def-use value-node storage=%s name=%s node_type=%s variable=%r dirty=%r tags=%r",
        key.token(),
        key.display_name,
        type(node).__name__,
        node.variable if isinstance(node, CVariable) else None,
        node.dirty if isinstance(node, CDirtyExpression) else None,
        node.tags if isinstance(node, (CVariable, CDirtyExpression)) else None,
    )


@cython.ccall
def _value_read_keys_8616(
    expr: object,
    segment_register_offsets: frozenset[int],
    *,
    include_virtual_carriers: cython.bint = False,
    include_stack_arguments: cython.bint = False,
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None = None,
) -> tuple[_DefUseValueRead8616, ...]:
    """Collect tracked storage views whose stored values are evaluated."""
    key: object
    node: object
    if expr is None:
        return ()
    _debug_call_reads_8616(expr)
    reads: list[_DefUseValueRead8616] = []
    for node in _iter_value_nodes_8616(expr, True):
        key = _storage_key_8616(
            node,
            segment_register_offsets,
            dynamic_array_as_object=True,
            include_virtual_carriers=include_virtual_carriers,
            include_stack_arguments=include_stack_arguments,
            stack_variable_offset_resolver=stack_variable_offset_resolver,
        )
        if key is None:
            continue
        reads.append(_DefUseValueRead8616(node=node, storage=key))
        _debug_value_read_8616(key, node)
    return tuple(reads)


@cython.ccall
def _tagged_location_8616(
    node: object, inherited: tuple[int | None, int | None],
) -> tuple[int | None, int | None]:
    """Return the instruction and block of one node, falling back to what its ancestor carried."""
    instruction_addr = inherited[0]
    block_addr = inherited[1]
    # Dynamic third-party angr boundary: tags are a plain dictionary on C nodes.
    tags = getattr(node, "tags", None)
    if isinstance(tags, dict):
        value = tags.get("ins_addr")
        if isinstance(value, int) and not isinstance(value, bool):
            instruction_addr = value
        value = tags.get("vex_block_addr")
        if isinstance(value, int) and not isinstance(value, bool):
            block_addr = value
    return instruction_addr, block_addr


@cython.ccall
def _inherited_instruction_addresses_8616(
    expr: object, carried: tuple[int | None, int | None] | None = None,
) -> dict[int, tuple[int | None, int | None]]:
    """Map each value node identity to the instruction and block of its nearest tagged ancestor.

    A structured read node rarely owns tags; the expression that consumes it
    does. The nearest tagged ancestor-or-self is the machine instruction the
    read belongs to. ``carried`` is the enclosing statement's own location: a
    bare slot-variable read is the whole statement, and the statement's tag is
    the machine instruction that read belongs to.
    """
    inherited: dict[cython.longlong, tuple[int | None, int | None]] = {}
    if not _structured_codegen_node_8616(expr):
        return inherited
    active: set[cython.longlong] = set()
    stack: list[tuple[object, tuple[int | None, int | None]]] = [(expr, carried if carried is not None else (None, None))]
    while stack:
        node, carried = stack.pop()
        if not _structured_codegen_node_8616(node):
            continue
        node_id = id(node)
        if node_id in active:
            continue
        active.add(node_id)
        location = _tagged_location_8616(node, carried)
        inherited[node_id] = location
        for attr in _structured_slot_names_8616(node):
            try:
                # Dynamic third-party angr boundary: child slots vary by node class.
                value = getattr(node, attr)
            except AttributeError:
                continue
            for child in _iter_c_node_children_8616(value, set()):
                stack.append((child, location))
    return inherited


def _storage_bytes_8616(key: DefUseStorageKey8616) -> frozenset[_DefUseStorageByte8616]:
    """Expand one alias-proven storage view into its covered byte identities."""
    return frozenset(
        _DefUseStorageByte8616(
            kind=key.kind,
            offset=offset,
            region=key.region,
            ssa_id=key.ssa_id,
        )
        for offset in range(key.offset, key.offset + key.width)
    )


@cython.ccall
def _predicate_leaf_token_8616(
    node: CVariable | CConstant,
    segment_register_offsets: frozenset[int],
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None,
) -> tuple[PredicateToken8616, frozenset[_DefUseStorageByte8616]] | None:
    """Return the storage/constant token for a leaf node."""
    key: object
    if isinstance(node, CVariable):
        key = _predicate_storage_key_8616(
            node,
            segment_register_offsets,
            stack_variable_offset_resolver=stack_variable_offset_resolver,
        )
        if key is None or not key.definition_trackable:
            return None
        return (
            (
                "storage",
                key.kind,
                key.offset,
                key.width,
                key.region,
                key.ssa_id,
            ),
            _storage_bytes_8616(key),
        )
    value = node.value
    if not isinstance(value, (bool, int, float, str, type(None))):
        return None
    return (("constant", type(value).__name__, value), frozenset())


@cython.ccall
def _predicate_op_token_8616(
    node: CUnaryOp | CBinaryOp,
    active: set[int],
    segment_register_offsets: frozenset[int],
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None,
) -> tuple[PredicateToken8616, frozenset[_DefUseStorageByte8616]] | None:
    """Build the unary/binary operator token for a predicate node."""
    lhs: object
    operand: object
    rhs: object
    if isinstance(node, CUnaryOp):
        operand = _predicate_node_token_8616(
            node.operand, active, segment_register_offsets, stack_variable_offset_resolver
        )
        if operand is None:
            return None
        operand_token, dependencies = operand
        if node.op == "Not":
            return (invert_predicate_token_8616(operand_token), dependencies)
        return (("unary", node.op, operand_token), dependencies)
    lhs = _predicate_node_token_8616(node.lhs, active, segment_register_offsets, stack_variable_offset_resolver)
    rhs = _predicate_node_token_8616(node.rhs, active, segment_register_offsets, stack_variable_offset_resolver)
    if lhs is None or rhs is None:
        return None
    lhs_token, lhs_dependencies = lhs
    rhs_token, rhs_dependencies = rhs
    return (
        ("binary", node.op, lhs_token, rhs_token),
        lhs_dependencies | rhs_dependencies,
    )


@cython.ccall
def _predicate_node_token_8616(
    node: object,
    active: set[int],
    segment_register_offsets: frozenset[int],
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None,
) -> tuple[PredicateToken8616, frozenset[_DefUseStorageByte8616]] | None:
    """Build a predicate token and its storage-byte dependencies."""
    node_id = id(node)
    if node_id in active:
        return None
    if isinstance(node, (CVariable, CConstant)):
        return _predicate_leaf_token_8616(
            node, segment_register_offsets, stack_variable_offset_resolver
        )
    if not isinstance(node, (CUnaryOp, CBinaryOp)):
        return None
    active.add(node_id)
    try:
        return _predicate_op_token_8616(
            node, active, segment_register_offsets, stack_variable_offset_resolver
        )
    finally:
        active.remove(node_id)


@cython.ccall
def _predicate_fact_8616(
    expression: object,
    segment_register_offsets: frozenset[int],
    *,
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None = None,
) -> _DefUsePredicate8616 | None:
    """Build an exact non-text predicate identity from structured C expressions."""
    result: object
    active: set[cython.longlong] = set()
    result = _predicate_node_token_8616(
        expression, active, segment_register_offsets, stack_variable_offset_resolver
    )
    if result is None:
        return None
    token, dependencies = result
    if not dependencies:
        return None
    return _DefUsePredicate8616(token=token, dependencies=dependencies)


@cython.ccall
def _intersect_defined_8616(
    states: list[set[_DefUseStorageByte8616]],
    fallback: set[_DefUseStorageByte8616],
) -> set[_DefUseStorageByte8616]:
    state: object
    if not states:
        return set(fallback)
    result = set(states[0])
    for state in states[1:]:
        result.intersection_update(state)
    return result


@cython.ccall
def _intersect_guarded_8616(
    states: list[dict[_DefUsePredicate8616, set[_DefUseStorageByte8616]]],
    fallback: dict[_DefUsePredicate8616, set[_DefUseStorageByte8616]],
) -> dict[_DefUsePredicate8616, set[_DefUseStorageByte8616]]:
    """Retain guarded definitions valid on every outgoing structured path."""
    predicate: object
    state: object
    if not states:
        return {predicate: set(definitions) for predicate, definitions in builtins.iter(fallback.items())}
    common_predicates = set(states[0])
    for state in states[1:]:
        common_predicates.intersection_update(state)
    result: dict[_DefUsePredicate8616, set[_DefUseStorageByte8616]] = {}
    for predicate in common_predicates:
        definitions = set(states[0][predicate])
        for state in states[1:]:
            definitions.intersection_update(state[predicate])
        if definitions:
            result[predicate] = definitions
    return result


@cython.ccall
def _intersect_flow_states_8616(
    states: list[_DefUseFlowState8616],
    fallback: _DefUseFlowState8616,
) -> _DefUseFlowState8616:
    """Merge structured paths using definite and guarded intersections."""
    states = [state for state in iter(states) if state.falls_through]
    if not states:
        terminated = fallback.copy()
        terminated.falls_through = False
        return terminated
    return _DefUseFlowState8616(
        defined=_intersect_defined_8616(
            [state.defined for state in iter(states)],
            fallback.defined,
        ),
        guarded=_intersect_guarded_8616(
            [state.guarded for state in iter(states)],
            fallback.guarded,
        ),
        falls_through=True,
    )


def _invalidate_guarded_definitions_8616(
    state: _DefUseFlowState8616,
    written: frozenset[_DefUseStorageByte8616] | set[_DefUseStorageByte8616],
) -> None:
    """Drop predicate proofs whose evaluated storage may have changed."""
    predicate: object
    if not written:
        return
    invalid = tuple(
        predicate
        for predicate in iter(state.guarded)
        if not predicate.dependencies.isdisjoint(written)
    )
    for predicate in invalid:
        del state.guarded[predicate]


@cython.ccall
def _activate_guarded_definitions_8616(
    state: _DefUseFlowState8616,
    predicate: _DefUsePredicate8616 | None,
) -> None:
    """Make definitions guarded by a proven true predicate definite in its body."""
    if predicate is None:
        return
    state.defined.update(state.guarded.get(predicate, ()))


@cython.ccall
def _inverted_predicate_fact_8616(
    predicate: _DefUsePredicate8616 | None,
) -> _DefUsePredicate8616 | None:
    """Return the exact complementary fact while preserving its dependencies."""
    if predicate is None:
        return None
    return _DefUsePredicate8616(
        token=invert_predicate_token_8616(predicate.token),
        dependencies=predicate.dependencies,
    )


def _invalidate_call_affected_guards_8616(
    expression: object,
    state: _DefUseFlowState8616,
    segment_register_offsets: frozenset[int],
    *,
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None = None,
) -> None:
    """Invalidate guards when a call can overwrite their predicate storage."""
    key: object
    node: object
    predicate: object
    value_nodes = _iter_value_nodes_8616(expression)
    if not any(isinstance(node, CFunctionCall) for node in iter(value_nodes)):
        return
    affected: set[_DefUseStorageByte8616] = set()
    for node in value_nodes:
        if not isinstance(node, CUnaryOp) or node.op != "Reference":
            continue
        key = _predicate_storage_key_8616(
            node.operand,
            segment_register_offsets,
            stack_variable_offset_resolver=stack_variable_offset_resolver,
        )
        if key is not None:
            affected.update(_storage_bytes_8616(key))
    for predicate in state.guarded:
        affected.update(
            dependency
            for dependency in iter(predicate.dependencies)
            if dependency.kind is not DefUseStorageKind8616.STACK_LOCAL
        )
    _invalidate_guarded_definitions_8616(state, affected)


def _switch_case_bodies_8616(cases: object) -> tuple[object, ...]:
    """Normalize the two CSwitchCase container shapes exposed by angr."""
    if isinstance(cases, dict):
        return tuple(cases.values())
    if isinstance(cases, (list, tuple)):
        return tuple(
            case_body
            for item in iter(cases)
            if isinstance(item, (list, tuple)) and len(item) == 2
            for _case_value, case_body in iter((item,))
        )
    return ()


def _debug_def_use_event_8616(
    event: str,
    key: DefUseStorageKey8616,
    defined: set[_DefUseStorageByte8616],
    *,
    context: str,
) -> None:
    """Log exact validator state when focused def-use diagnostics are enabled."""
    if os.environ.get("INERTIA_DEBUG_DEF_USE", "").strip().lower() not in {"1", "true", "yes", "on"}:
        return
    logging.getLogger(__name__).warning(
        "def-use event=%s context=%s storage=%s defined=%s",
        event,
        context,
        key.token(),
        tuple(item.token() for item in builtins.iter(sorted(defined))),
    )


@cython.dataclasses.dataclass()
class _DefUseWalker8616:
    """Flow-state walker for structured def-use validation."""

    report: _MutableDefUseReport8616
    definitions_by_call: Mapping[cython.longlong, tuple[DefUseCallOutputDefinition8616, ...]]
    proofs_by_read: Mapping[cython.longlong, IndexedStackReadProof8616]
    segment_register_offsets: frozenset[int]
    entry_defined_segment_register_offsets: frozenset[int]
    packed_status_flag_preservation: PackedStatusFlagPreservationEvidence8616 | None
    include_virtual_carriers: cython.bint
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None
    #: The machine enters every function with the caller's stack pointer, so a
    #: read of the SP carrier before any own write reproduces the machine.
    architectural_stack_pointer_offsets: frozenset[int] = frozenset()
    machine_uninitialized_reads: MachineUninitializedStackReads8616 | None = None
    break_exit_scopes: list[list[_DefUseFlowState8616] | None] = field(default_factory=list)

    @cython.ccall
    @cython.locals(instruction_address=object, read=object)
    def check_reads(
        self,
        expr: OpaqueValidationNode8616,
        defined: set[_DefUseStorageByte8616],
        *,
        context: str,
        architectural_live_in_register_offsets: frozenset[int] = frozenset(),
        carried: tuple[int | None, int | None] | None = None,
    ) -> None:
        """Record issues for reads not proven defined on this path."""
        machine_addr: object
        inherited: dict[int, tuple[int | None, int | None]] | None = None
        try:
            instruction_address = expr.tags.get("ins_addr")
        except AttributeError:
            instruction_address = None
        if (
            self.packed_status_flag_preservation is not None
            and self.packed_status_flag_preservation.covers_instruction(instruction_address)
        ):
            architectural_live_in_register_offsets |= frozenset(
                {self.packed_status_flag_preservation.register_offset}
            )
        reads = _value_read_keys_8616(
            expr,
            self.segment_register_offsets,
            include_virtual_carriers=self.include_virtual_carriers,
            include_stack_arguments=True,
            stack_variable_offset_resolver=self.stack_variable_offset_resolver,
        )
        self.report.raw_fact_count += len(reads)
        self.report.normalized_fact_count += len(reads)
        self.report.classified_fact_count += len(reads)
        for read in reads:
            if self._read_is_defined_8616(read, defined, architectural_live_in_register_offsets):
                self.report.materialized_count += 1
                continue
            if inherited is None:
                inherited = _inherited_instruction_addresses_8616(expr, carried)
            machine_addr = self._machine_read_instruction_8616(read, inherited, defined)
            if machine_addr is not None:
                # The machine program reads the same frame bytes undefined at the
                # same instruction: the structured read reproduces it.
                self.report.materialized_count += 1
                self.report.machine_reads.append(
                    DefUseMachineRead8616(
                        storage=read.storage, context=context, instruction_addr=machine_addr,
                    )
                )
                continue
            _debug_def_use_event_8616("issue", read.storage, defined, context=context)
            if os.environ.get("INERTIA_DEBUG_DEF_USE"):
                logging.getLogger(__name__).warning(
                    "def-use issue-node node_type=%s repr=%r tags=%r",
                    type(read.node).__name__,
                    read.node,
                    getattr(read.node, "tags", None),
                )
            if os.environ.get("INERTIA_DEBUG_DEF_USE"):
                _debug_machine_evidence_8616(
                    context, read.storage, self.machine_uninitialized_reads,
                )
            self.report.issues.append(DefUseIssue8616(storage=read.storage, context=context))

    @cython.ccall
    def _machine_read_evidence_8616(
        self, read: _DefUseValueRead8616,
    ) -> MachineUninitializedStackReads8616 | None:
        """Return the machine-uninitialized evidence for one frame read, else ``None``.

        Every machine-BP byte is machine-defined at a ``bp``-relative read
        (negative offsets: the callee's own frame; BP+0..1: the saved BP the
        callee's own push wrote; BP+2..3: the caller's return address; BP+4 and
        above: the caller-provided argument region), so a read the IR owner
        proves precedes any BP-relative store reproduces the machine.
        """
        evidence = self.machine_uninitialized_reads
        key = read.storage
        if (
            not isinstance(evidence, MachineUninitializedStackReads8616)
            or not evidence.complete
            or key.kind is not DefUseStorageKind8616.STACK_LOCAL
            or not key.definition_trackable
        ):
            return None
        return evidence

    def _machine_read_instruction_8616(
        self, read: _DefUseValueRead8616,
        inherited: Mapping[int, tuple[int | None, int | None]],
        defined: set[_DefUseStorageByte8616],
    ) -> int | None:
        """Return the instruction of a frame read the machine program makes uninitialized, else None."""
        evidence = self._machine_read_evidence_8616(read)
        if evidence is None:
            return None
        key = read.storage
        located = inherited.get(id(read.node)) if isinstance(inherited, Mapping) else None
        if not isinstance(located, tuple) or not isinstance(located[0], int):
            return None
        instruction_addr = located[0]
        block_addr = located[1] if isinstance(located[1], int) else evidence.block_containing_8616(instruction_addr)
        if not isinstance(block_addr, int):
            return None
        span = range(key.offset, key.offset + key.width)
        if evidence.reads_uninitialized_before_8616(block_addr, instruction_addr, span):
            return instruction_addr
        # A straddling read mixes callee-written and caller-provided bytes: the
        # machine reproduces it when the machine reads every byte the structured
        # program has not already defined at this instruction.
        return instruction_addr if self._straddle_machine_read_8616(
            evidence, block_addr, instruction_addr, key, defined,
        ) else None

    @cython.ccall
    def _straddle_machine_read_8616(
        self,
        evidence: MachineUninitializedStackReads8616,
        block_addr: cython.longlong,
        instruction_addr: cython.longlong,
        key: DefUseStorageKey8616,
        defined: set[_DefUseStorageByte8616],
    ) -> cython.bint:
        """Return whether the machine reads every byte one read's span lacks in ``defined``."""
        machine_bytes = evidence.unread_bytes_before_8616(
            block_addr, instruction_addr, range(key.offset, key.offset + key.width),
        )
        if not machine_bytes:
            return False
        byte: cython.longlong
        for byte in range(key.offset, key.offset + key.width):
            if byte in machine_bytes:
                continue
            if _DefUseStorageByte8616(kind=key.kind, offset=byte, region=key.region, ssa_id=key.ssa_id) in defined:
                continue
            return False
        return True

    @cython.ccall
    @cython.locals(proof=object)
    def _read_is_defined_8616(
        self,
        read: _DefUseValueRead8616,
        defined: set[_DefUseStorageByte8616],
        architectural_live_in_register_offsets: frozenset[int],
    ) -> cython.bint:
        """Return whether one collected read is proven defined here."""
        key = read.storage
        proof = self.proofs_by_read.get(id(read.node))
        proof_matches = (
            isinstance(read.node, CIndexedVariable)
            and proof is not None
            and proof.matches(
                read.node,
                array_offset=key.offset,
                array_width=key.width,
            )
        )
        segment_live_in = (
            key.kind is DefUseStorageKind8616.SEGMENT_CARRIER
            and key.offset in self.entry_defined_segment_register_offsets
        )
        packed_preservation_live_in = (
            key.kind is DefUseStorageKind8616.REGISTER_CARRIER
            and key.offset in architectural_live_in_register_offsets
        )
        stack_pointer_live_in = (
            key.kind is DefUseStorageKind8616.REGISTER_CARRIER
            and key.offset in self.architectural_stack_pointer_offsets
        )
        return (
            proof_matches
            or segment_live_in
            or packed_preservation_live_in
            or stack_pointer_live_in
            or (key.definition_trackable and _storage_bytes_8616(key).issubset(defined))
        )

    @cython.ccall
    def check_lvalue_reads(
        self,
        lhs: object,
        defined: set[_DefUseStorageByte8616],
        *,
        context: str,
    ) -> None:
        """Validate only value-evaluated operands of an assignment lvalue."""
        if isinstance(lhs, CIndexedVariable):
            self.check_reads(lhs.index, defined, context=f"{context}.index")
            base = lhs.variable
            if isinstance(base, CVariable) and isinstance(
                base.type,
                (SimTypeArray, SimTypeFixedSizeArray),
            ):
                return
            self.check_reads(base, defined, context=f"{context}.base")
            return
        self.check_reads(lhs, defined, context=context)

    @cython.ccall
    def apply_call_output_definitions(
        self,
        expr: object,
        state: _DefUseFlowState8616,
        *,
        context: str,
    ) -> None:
        """Apply only lowering-proven output ranges after their owning call executes."""
        definition: object
        value_node: object
        _invalidate_call_affected_guards_8616(
            expr,
            state,
            self.segment_register_offsets,
            stack_variable_offset_resolver=self.stack_variable_offset_resolver,
        )
        for value_node in _iter_value_nodes_8616(expr):
            if not isinstance(value_node, CFunctionCall):
                continue
            for definition in self.definitions_by_call.get(id(value_node), ()):
                key = definition.storage_key()
                storage_bytes = _storage_bytes_8616(key)
                _debug_def_use_event_8616("call-define", key, state.defined, context=context)
                _invalidate_guarded_definitions_8616(state, storage_bytes)
                state.defined.update(storage_bytes)

    @cython.ccall
    def _walk_value_expression_8616(
        self,
        expr: object,
        state: _DefUseFlowState8616,
        context: str,
        apply_call_outputs: cython.bint,
        live_in_register_offsets: frozenset[int] = frozenset(),
        carried: tuple[int | None, int | None] | None = None,
    ) -> None:
        """Apply ordered def-use transfers for one value-evaluated expression.

        A :class:`CMultiStatementExpression` renders the call-wrapper shape
        ``(carrier = arg, sp = ..., callee(carrier), ..., result)``: its
        statements evaluate left to right, so each embedded assignment must
        define its storage before later operands read it. Without this walk
        the carrier reads are reported uninitialized even though the
        rendered program defines them first.
        """
        statement: object
        if isinstance(expr, CMultiStatementExpression):
            for statement in expr.stmts.statements:
                if isinstance(statement, CAssignment):
                    self._walk_assignment_8616(statement, state, context=f"{context}.multi")
                elif isinstance(statement, CExpressionStatement):
                    self._walk_value_expression_8616(
                        statement.expr, state, context=f"{context}.multi", apply_call_outputs=True,
                    )
                else:
                    self._walk_value_expression_8616(
                        statement, state, context=f"{context}.multi", apply_call_outputs=True,
                    )
            self._walk_value_expression_8616(
                expr.expr, state, context=f"{context}.value", apply_call_outputs=apply_call_outputs,
            )
            return
        self._apply_nested_multi_statement_defs_8616(expr, state, context)
        self.check_reads(
            expr,
            state.defined,
            context=context,
            architectural_live_in_register_offsets=live_in_register_offsets,
            carried=carried,
        )
        if apply_call_outputs:
            self.apply_call_output_definitions(expr, state, context=context)

    @cython.ccall
    def _apply_nested_multi_statement_defs_8616(
        self, expr: object, state: _DefUseFlowState8616, context: str,
    ) -> None:
        """Apply definitions from multi statement expressions nested in a value.

        Structuring may wrap a call wrapper inside a composite condition
        (``CmpEQ(MultiStatementExpression, const)``); the wrapper's embedded
        assignments still evaluate before the enclosing expression's reads,
        so their definitions must register before the bulk read check. The
        bulk read collector skips multi statement subtrees, so the reads
        this walk checks through embedded assignments stay single-counted.
        """
        value: object
        if isinstance(expr, CMultiStatementExpression):
            statement: object
            for statement in expr.stmts.statements:
                if isinstance(statement, CAssignment):
                    self._walk_assignment_8616(statement, state, context=f"{context}.nested")
                elif isinstance(statement, CExpressionStatement):
                    self._apply_nested_multi_statement_defs_8616(
                        statement.expr, state, context=f"{context}.nested",
                    )
                else:
                    self._apply_nested_multi_statement_defs_8616(
                        statement, state, context=f"{context}.nested",
                    )
            self._apply_nested_multi_statement_defs_8616(
                expr.expr, state, context=f"{context}.nested",
            )
            return
        for attr in _structured_slot_names_8616(expr):
            try:
                # Dynamic third-party angr/codegen boundary.
                value = getattr(expr, attr)
            except Exception:
                continue
            for child in _iter_c_node_children_8616(value, set()):
                self._apply_nested_multi_statement_defs_8616(
                    child, state, context=f"{context}.nested",
                )

    @cython.ccall
    def _walk_assignment_8616(
        self, node: CAssignment, state: _DefUseFlowState8616, context: str
    ) -> _DefUseFlowState8616:
        """Apply the def-use transfer for one CAssignment."""
        lhs_key: object
        predicate_lhs_key: object
        _debug_assignment_read_8616(node, context)
        preservation_offsets: frozenset[cython.longlong] = frozenset()
        if self.packed_status_flag_preservation is not None and self.packed_status_flag_preservation.covers_instruction(
            node.tags.get("ins_addr")
        ):
            preservation_offsets = frozenset({self.packed_status_flag_preservation.register_offset})
        self._walk_value_expression_8616(
            node.rhs,
            state,
            context=f"{context}.rhs",
            apply_call_outputs=True,
            live_in_register_offsets=preservation_offsets,
            carried=_tagged_location_8616(node, (None, None)),
        )
        predicate_lhs_key = _predicate_storage_key_8616(
            node.lhs,
            self.segment_register_offsets,
            stack_variable_offset_resolver=self.stack_variable_offset_resolver,
        )
        if predicate_lhs_key is None:
            predicate_lhs_key = _semantic_partial_lvalue_storage_key_8616(
                node.lhs,
                self.segment_register_offsets,
                include_stack_arguments=True,
                stack_variable_offset_resolver=self.stack_variable_offset_resolver,
            )
        if predicate_lhs_key is not None:
            _invalidate_guarded_definitions_8616(
                state,
                _storage_bytes_8616(predicate_lhs_key),
            )
        lhs_key = _storage_key_8616(
            node.lhs,
            self.segment_register_offsets,
            include_virtual_carriers=self.include_virtual_carriers,
            include_stack_arguments=True,
            stack_variable_offset_resolver=self.stack_variable_offset_resolver,
        )
        if lhs_key is None:
            lhs_key = _semantic_partial_lvalue_storage_key_8616(
                node.lhs,
                self.segment_register_offsets,
                include_stack_arguments=True,
                stack_variable_offset_resolver=self.stack_variable_offset_resolver,
            )
        if lhs_key is None:
            self.check_lvalue_reads(node.lhs, state.defined, context=f"{context}.lhs")
        elif lhs_key.definition_trackable:
            _debug_def_use_event_8616("define", lhs_key, state.defined, context=context)
            state.defined.update(_storage_bytes_8616(lhs_key))
        return state

    @cython.ccall
    def _walk_if_else_8616(
        self, node: CIfElse, state: _DefUseFlowState8616, context: str
    ) -> _DefUseFlowState8616:
        """Merge branch def-use states for one CIfElse node."""
        branch: object
        condition: object
        index: object
        branch_states: list[_DefUseFlowState8616] = []
        branch_predicates: list[_DefUsePredicate8616 | None] = []
        for index, (condition, branch) in enumerate(node.condition_and_nodes):
            self._walk_value_expression_8616(
                condition, state, context=f"{context}.if{index}.condition", apply_call_outputs=False,
            )
            predicate = _predicate_fact_8616(
                condition,
                self.segment_register_offsets,
                stack_variable_offset_resolver=self.stack_variable_offset_resolver,
            )
            branch_predicates.append(predicate)
            branch_incoming = state.copy()
            _activate_guarded_definitions_8616(branch_incoming, predicate)
            branch_states.append(
                self.walk(
                    branch,
                    branch_incoming,
                    context=f"{context}.if{index}.body",
                )
            )
        if node.else_node is None:
            branch_states.append(state.copy())
        else:
            else_incoming = state.copy()
            if len(branch_predicates) == 1:
                _activate_guarded_definitions_8616(
                    else_incoming,
                    _inverted_predicate_fact_8616(branch_predicates[0]),
                )
            branch_states.append(
                self.walk(node.else_node, else_incoming, context=f"{context}.else")
            )
        merged = _intersect_flow_states_8616(branch_states, state)
        if (
            node.else_node is None
            and len(branch_states) == 2
            and len(branch_predicates) == 1
            and branch_predicates[0] is not None
        ):
            guarded_definitions = branch_states[0].defined - state.defined
            if guarded_definitions:
                merged.guarded.setdefault(branch_predicates[0], set()).update(
                    guarded_definitions
                )
        return merged

    @cython.ccall
    def _walk_for_loop_8616(
        self, node: CForLoop, state: _DefUseFlowState8616, context: str
    ) -> _DefUseFlowState8616:
        """Apply the conservative single-pass transfer for a CForLoop."""
        initialized = self.walk(node.initializer, state, context=f"{context}.for.init")
        self._walk_value_expression_8616(
            node.condition, initialized, context=f"{context}.for.condition", apply_call_outputs=False,
        )
        body_incoming = initialized.copy()
        _activate_guarded_definitions_8616(
            body_incoming,
            _predicate_fact_8616(
                node.condition,
                self.segment_register_offsets,
                stack_variable_offset_resolver=self.stack_variable_offset_resolver,
            ),
        )
        self.break_exit_scopes.append([])
        try:
            body_state = self.walk(node.body, body_incoming, context=f"{context}.for.body")
        finally:
            self.break_exit_scopes.pop()
        iterated = self.walk(node.iterator, body_state, context=f"{context}.for.iterator")
        initialized.guarded = _intersect_guarded_8616(
            [initialized.guarded, iterated.guarded],
            initialized.guarded,
        )
        return initialized

    @cython.ccall
    def _walk_while_loop_8616(
        self, node: CWhileLoop, state: _DefUseFlowState8616, context: str
    ) -> _DefUseFlowState8616:
        """Apply the single-pass transfer for a CWhileLoop."""
        self._walk_value_expression_8616(
            node.condition, state, context=f"{context}.while.condition", apply_call_outputs=False,
        )
        body_incoming = state.copy()
        _activate_guarded_definitions_8616(
            body_incoming,
            _predicate_fact_8616(
                node.condition,
                self.segment_register_offsets,
                stack_variable_offset_resolver=self.stack_variable_offset_resolver,
            ),
        )
        break_exit_states: list[_DefUseFlowState8616] = []
        self.break_exit_scopes.append(break_exit_states)
        try:
            body_state = self.walk(node.body, body_incoming, context=f"{context}.while.body")
        finally:
            self.break_exit_scopes.pop()
        state.guarded = _intersect_guarded_8616(
            [state.guarded, body_state.guarded],
            state.guarded,
        )
        if (
            isinstance(node.condition, CConstant)
            and isinstance(node.condition.value, (bool, int))
            and bool(node.condition.value)
            and break_exit_states
        ):
            return _intersect_flow_states_8616(break_exit_states, state)
        return state

    @cython.ccall
    def _walk_switch_8616(
        self, node: CSwitchCase, state: _DefUseFlowState8616, context: str
    ) -> _DefUseFlowState8616:
        """Merge per-case def-use states for one CSwitchCase node."""
        self._walk_value_expression_8616(
            node.switch, state, context=f"{context}.switch.selector", apply_call_outputs=False,
        )
        self.break_exit_scopes.append(None)
        try:
            branch_states = [
                self.walk(branch, state, context=f"{context}.switch.case")
                for branch in builtins.iter(_switch_case_bodies_8616(node.cases))
            ]
        finally:
            self.break_exit_scopes.pop()
        if node.default is None:
            branch_states.append(state.copy())
        else:
            self.break_exit_scopes.append(None)
            try:
                branch_states.append(self.walk(node.default, state, context=f"{context}.switch.default"))
            finally:
                self.break_exit_scopes.pop()
        return _intersect_flow_states_8616(branch_states, state)

    def check_direct_flow(
        self, plan: DirectFlowPlan8616, entry: _DefUseFlowState8616,
    ) -> None:
        """Check each reachable occurrence once with every incoming definition.

        A goto replaces the normal successor. Label and goto nodes themselves
        perform no reads once the direct destination is proved. Normal arms
        without labels or jumps retain the structured predicate transfer.
        """
        assert plan.entry is not None
        pending: dict[int, list[_DefUseFlowState8616]] = {plan.entry: [entry]}
        for position in plan.order:
            incoming = pending.pop(position, None)
            if not incoming:
                continue
            step = plan.steps[position]
            state = _intersect_flow_states_8616(incoming, entry)
            if step.predicate:
                self._walk_value_expression_8616(
                    step.node, state, context=step.context, apply_call_outputs=False,
                )
                predicate = _predicate_fact_8616(
                    step.node, self.segment_register_offsets,
                    stack_variable_offset_resolver=self.stack_variable_offset_resolver,
                )
                if step.alternative is not None:
                    alternate = state.copy()
                    _activate_guarded_definitions_8616(alternate, _inverted_predicate_fact_8616(predicate))
                    pending.setdefault(step.alternative, []).append(alternate)
                _activate_guarded_definitions_8616(state, predicate)
            elif not isinstance(step.node, (CGoto, CLabel)):
                state = self.walk(step.node, state, context=step.context)
            if state.falls_through and step.successor is not None:
                pending.setdefault(step.successor, []).append(state)

    @cython.ccall
    def walk(
        self,
        node: object,
        incoming: _DefUseFlowState8616,
        *,
        context: str,
    ) -> _DefUseFlowState8616:
        """Apply the def-use transfer for one structured statement."""
        index: object
        statement: object
        state = incoming.copy()
        if node is None:
            return state
        if isinstance(node, CStatements):
            for index, statement in enumerate(node.statements):
                if not state.falls_through:
                    break
                state = self.walk(statement, state, context=f"{context}.stmt{index}")
            return state
        if isinstance(node, CAssignment):
            return self._walk_assignment_8616(node, state, context)
        if isinstance(node, CExpressionStatement):
            self._walk_value_expression_8616(
                node.expr, state, context=f"{context}.expr", apply_call_outputs=True,
            )
            return state
        if isinstance(node, CReturn):
            self._walk_value_expression_8616(
                node, state, context=context, apply_call_outputs=True,
            )
            state.falls_through = False
            return state
        return self._walk_tail_8616(node, state, context)

    @cython.ccall
    def _walk_tail_8616(
        self, node: object, state: _DefUseFlowState8616, context: str
    ) -> _DefUseFlowState8616:
        """Apply the transfer for break/branch/loop/switch statement kinds."""
        if isinstance(node, CBreak):
            if self.break_exit_scopes and self.break_exit_scopes[-1] is not None:
                self.break_exit_scopes[-1].append(state.copy())
            return state
        if isinstance(node, CIfElse):
            return self._walk_if_else_8616(node, state, context)
        if isinstance(node, CForLoop):
            return self._walk_for_loop_8616(node, state, context)
        if isinstance(node, CWhileLoop):
            return self._walk_while_loop_8616(node, state, context)
        if isinstance(node, CDoWhileLoop):
            self.break_exit_scopes.append([])
            try:
                body_state = self.walk(node.body, state, context=f"{context}.do.body")
            finally:
                self.break_exit_scopes.pop()
            self._walk_value_expression_8616(
                node.condition, body_state, context=f"{context}.do.condition", apply_call_outputs=False,
            )
            return body_state
        if isinstance(node, CSwitchCase):
            return self._walk_switch_8616(node, state, context)
        self._walk_value_expression_8616(
            node, state, context=context, apply_call_outputs=True,
        )
        return state


def _debug_machine_evidence_8616(
    context: str, storage: DefUseStorageKey8616, evidence: MachineUninitializedStackReads8616 | None,
) -> None:
    """Print why one refused read has or lacks machine-uninitialized evidence (diagnostics)."""
    spans = None
    machine = evidence if isinstance(evidence, MachineUninitializedStackReads8616) else None
    if machine is not None and isinstance(machine.spans, Mapping):
        blocks = []
        for block, block_spans in builtins.iter(machine.spans.items()):
            blocks.append((hex(block), sorted(builtins.iter(block_spans))))
        spans = blocks[:8]
    logging.getLogger(__name__).warning(
        "def-use machine-evidence context=%s storage=%s evidence=%s complete=%s spans=%s",
        context,
        storage.token(),
        type(evidence).__name__ if evidence is not None else None,
        machine.complete if machine is not None else None,
        spans,
    )


@cython.ccall
def _debug_assignment_read_8616(node: CAssignment, context: str) -> None:
    """Emit opt-in diagnostics for one CAssignment walk step."""
    if os.environ.get("INERTIA_DEBUG_DEF_USE", "").strip().lower() not in {
        "1",
        "true",
        "yes",
        "on",
    }:
        return
    lhs_variable = node.lhs.variable if isinstance(node.lhs, CVariable) else None
    lhs_name = lhs_variable.name if isinstance(lhs_variable, SimStackVariable) else None
    lhs_offset = lhs_variable.offset if isinstance(lhs_variable, SimStackVariable) else None
    rhs_op = node.rhs.op if isinstance(node.rhs, CUnaryOp) else None
    rendered = node.c_repr()
    if len(rendered) > 200:
        rendered = rendered[:200] + "..."
    logging.getLogger(__name__).warning(
        "def-use assignment context=%s lhs=%s lhs_type=%s lhs_variable=%r "
        "offset=%s rhs=%s rhs_op=%s tags=%r rendered=%s",
        context,
        lhs_name,
        type(node.lhs).__name__,
        lhs_variable,
        lhs_offset,
        type(node.rhs).__name__,
        rhs_op,
        node.tags,
        rendered,
    )


@cython.ccall
def validate_structured_def_use_8616(
    root: object,
    *,
    call_output_definitions: Mapping[int, tuple[DefUseCallOutputDefinition8616, ...]] | None = None,
    indexed_stack_read_proofs: Mapping[int, IndexedStackReadProof8616] | None = None,
    entry_defined_stack_ranges: tuple[DefUseEntryStackRange8616, ...] = (),
    entry_defined_registers: tuple[object, ...] = (),
    segment_register_offsets: frozenset[int] = frozenset(),
    entry_defined_segment_register_offsets: frozenset[int] = frozenset(),
    architectural_stack_pointer_offsets: frozenset[int] = frozenset(),
    packed_status_flag_preservation: PackedStatusFlagPreservationEvidence8616 | None = None,
    include_virtual_carriers: cython.bint = False,
    stack_variable_offset_resolver: StackVariableOffsetResolver8616 | None = None,
    machine_uninitialized_reads: MachineUninitializedStackReads8616 | None = None,
) -> DefUseValidationReport8616:
    """Validate definitely assigned stack and register reads in structured C.

    Positive ``BP`` reads are always classified, but only explicit machine-BP
    argument ranges are initialized at entry. Register arguments are initialized
    only when the caller supplies their exact C variables. Segment carriers are
    initialized only when typed IR state proves their architectural live-in
    offsets. Other register and segment carriers without complete angr
    region/SSA identity remain classified but are not treated as defined.
    Constant indexed stack-array accesses use their exact element range.
    Dynamic indexed reads conservatively require the complete bounded array to
    be definitely assigned; a dynamic store never defines the complete array.
    Virtual carriers are opt-in because legal lowering regenerates their SSA
    identities; the final emission guard enables them after mutation stops.

    ``machine_uninitialized_reads`` is the IR owner's typed evidence of frame
    bytes the machine program reads before any BP-relative store. A structured
    read of such a byte at that instruction is reported in ``machine_reads``
    instead of ``issues``; without the evidence every undefined read is an issue.
    """
    key: object
    register_node: object
    stack_range: object
    report = _MutableDefUseReport8616()
    walker = _DefUseWalker8616(
        report=report,
        definitions_by_call=call_output_definitions or {},
        proofs_by_read=indexed_stack_read_proofs or {},
        segment_register_offsets=segment_register_offsets,
        entry_defined_segment_register_offsets=entry_defined_segment_register_offsets,
        architectural_stack_pointer_offsets=architectural_stack_pointer_offsets,
        packed_status_flag_preservation=packed_status_flag_preservation,
        include_virtual_carriers=include_virtual_carriers,
        stack_variable_offset_resolver=stack_variable_offset_resolver,
        machine_uninitialized_reads=machine_uninitialized_reads,
    )
    entry_defined: set[_DefUseStorageByte8616] = set()
    for stack_range in entry_defined_stack_ranges:
        entry_defined.update(_storage_bytes_8616(stack_range.storage_key()))
    for register_node in entry_defined_registers:
        key = _register_storage_key_8616(register_node, segment_register_offsets)
        if key is not None and key.definition_trackable:
            entry_defined.update(_storage_bytes_8616(key))
    entry = _DefUseFlowState8616(defined=entry_defined, guarded={})
    plan = direct_flow_plan_8616(root)
    if plan.status is DirectFlowStatus8616.ORDERED:
        walker.check_direct_flow(plan, entry)
    else:
        if plan.status is not DirectFlowStatus8616.STRUCTURED:
            logging.getLogger(__name__).debug(
                "structured def-use fallback status=%s context=%s", plan.status.value, plan.context,
            )
        walker.walk(root, entry, context="root")
    return report.freeze()
