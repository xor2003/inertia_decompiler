# cython: language_level=3, infer_types=True
"""Materialize typed direct-call identities and declarations.

Layer: Types/lowering.
Responsibility: lower typed callsite summaries into canonical direct-call
identities and recompilable declaration metadata after structuring creates calls.
Consumes alias, widening, and typed facts.
Do not recover semantics from COD, source, assembly, or rendered C text.
Forbidden: source/COD/assembly/rendered-C recovery, callee prototype mutation,
call-argument repair, or call-body mutation.
"""

from __future__ import annotations

import builtins
import dataclasses
import logging
import operator
import os
import re
from collections.abc import Mapping, Sequence
from enum import Enum
from typing import TYPE_CHECKING, Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen.c import CConstant, CFunctionCall, CUnaryOp
from angr.knowledge_plugins.functions import Function
from angr.sim_type import (
    SimStruct,
    SimType,
    SimTypeArray,
    SimTypeBottom,
    SimTypeChar,
    SimTypeFixedSizeArray,
    SimTypeFunction,
    SimTypeInt,
    SimTypePointer,
)
from archinfo import Arch

from inertia.lowering.analysis_helpers import preferred_known_helper_signature_decl
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.lowering.codegen_metadata import get_codegen_sequence_attr, set_codegen_sequence_attr
from inertia.pipeline.errors import PipelineHardError
from inertia.semantics.call_target_identity import normalize_x86_16_call_target_addr_8616
from inertia.semantics.callsite_summary import (
    CallsiteArgumentClass8616,
    CallsiteMachineFrameKind8616,
    CallsiteSummary8616,
    caller_return_use_evidence_by_addr_8616,
    callsite_machine_frame_kind_8616,
    callsite_summary_inventory_8616,
    structured_callsite_addr_8616,
)

from .authoritative_function_prototypes import (
    authoritative_function_prototype_8616,
    authoritative_function_prototype_for_address_8616,
)
from .c_runtime_header import (
    KNOWN_EXTERNAL_RETURN_TYPES_8616,
    is_lowered_runtime_macro_8616,
    runtime_helper_declaration_8616,
)
from .call_stack_byte_arguments import StackByteCensus8616, prove_stack_byte_census_8616
from .callee_argument_width_evidence import collect_callee_argument_width_evidence_8616
from .callee_global_object_type_surface import resolved_type_8616
from .callee_pointer_evidence import callee_pointer_argument_is_proven_8616
from .callsite_pointer_tables import (
    callsite_pointer_table_argument_type_8616,
    materialize_callsite_pointer_table_types_8616,
)
from .dos_interrupt_abi import dos_interrupt_prototype_declaration_8616
from .interprocedural_storage_contracts import (
    StorageTrialRole8616,
    StorageTrialSignedness8616,
    StorageTrialValueClass8616,
)
from .interprocedural_storage_simtypes import (
    StorageSimTypeVerdict8616,
    storage_contract_return_type_8616,
)
from .interprocedural_storage_transaction import (
    accepted_callsite_storage_binding_8616,
    function_storage_resolution_8616,
)
from .return_type_evidence import (
    caller_return_use_evidence_proves_unused_8616,
    collect_unobserved_callee_void_evidence_8616,
)
from .scalar_interface_transport import current_scalar_interface_8616

if TYPE_CHECKING:
    from .interprocedural_storage_contracts import (
        CallsiteStorageBinding8616,
        FunctionStorageContract8616,
        FunctionStorageResolution8616,
    )

__all__ = [
    "CallTargetIdentityStats8616",
    "CallsiteArgumentProof8616",
    "CallsiteCResultContract8616",
    "CallsiteCResultKind8616",
    "CallsiteDeclarationProof8616",
    "CallsitePointeeState8616",
    "canonicalize_callsite_target_identities_8616",
    "materialize_callsite_prototype_declarations_8616",
]

_C_IDENTIFIER_RE_8616 = re.compile(r"[A-Za-z_]\w*")
_DECLARATION_NAME_RE_8616 = re.compile(
    r"^\s*[A-Za-z_][\w\s*]*?\s+(?P<name>[A-Za-z_]\w*)\s*\("
)
_LOGGER = logging.getLogger(__name__)


class _CodegenSurface8616(Protocol):
    """Owned view of dynamic codegen fields consumed by this lowering pass."""

    cfunc: object
    _inertia_callsite_summaries: object
    _inertia_callsite_c_result_contracts_8616: dict[int, CallsiteCResultContract8616]
    _inertia_call_target_identity_stats_8616: CallTargetIdentityStats8616


class _CFunctionSurface8616(Protocol):
    """Minimal structured function boundary used to find the current root."""

    statements: object
    body: object


class _NamedFunctionSurface8616(Protocol):
    """Minimal callee identity exposed by angr function objects."""

    name: object


class _AddressedFunctionSurface8616(Protocol):
    """Minimal callee identity used for target-backed summary rebinding."""

    addr: object
    name: object


class _FunctionManagerSurface8616(Protocol):
    """Minimal project function lookup used at the angr boundary."""

    def function(self, *, addr: cython.longlong, create: cython.bint) -> Function | None:
        """Return the function at an exact target address."""


class _KnowledgeBaseSurface8616(Protocol):
    """Minimal knowledge-base surface used for exact target lookup."""

    functions: _FunctionManagerSurface8616


class _ProjectSurface8616(Protocol):
    """Minimal project surface used for exact target lookup."""

    arch: Arch
    kb: _KnowledgeBaseSurface8616
    _inertia_original_linear_delta: object


class _PrototypeFunctionSurface8616(Protocol):
    """Typed callee prototype boundary used by declaration lowering."""

    prototype: object | None


class _TargetProjectSurface8616(Protocol):
    """Minimal owned project policy used to select the generated-C ABI."""

    _inertia_c_target: str


class _TypedExpressionSurface8616(Protocol):
    """Minimal structured expression type boundary exposed by angr."""

    type: object


@dataclasses.dataclass(frozen=True, )
class _CallsiteDeclarationInterface8616:
    """Typed callsite fields that determine one generated C declaration."""

    target_addr: int | None
    argument_widths: tuple[int, ...]
    stack_probe_helper: cython.bint


_VOID_POINTER_TYPE_NAME_8616 = "void *"


class CallsitePointeeState8616(Enum):
    """How the pointee of one proven pointer argument is settled."""

    PROVEN = "proven"
    UNDETERMINED = "undetermined"
    CONFLICTING = "conflicting"


@dataclasses.dataclass(frozen=True, )
class CallsiteArgumentProof8616:
    """One argument's class as one call site proves it.

    ``value_class`` is the typed value/pointer class and ``width`` the proven
    slot width in bytes. ``name`` is the parameter name, ``type_name`` the C
    type spelling without it, and ``text`` the rendered parameter
    declaration. ``pointee`` settles a pointer's pointee: one proven type,
    none determined by the site (``void *``), or different types across the
    joined sites (``void *``).
    """

    value_class: CallsiteArgumentClass8616
    width: cython.longlong
    name: str
    type_name: str
    text: str
    pointee: CallsitePointeeState8616 = CallsitePointeeState8616.PROVEN

    def render(self) -> str:
        """Render the parameter declaration this site proved."""
        return self.text

    def _with_conflicting_pointee_8616(self) -> CallsiteArgumentProof8616:
        """Return this proof with its pointee left to the callee."""
        return dataclasses.replace(
            self,
            type_name=_VOID_POINTER_TYPE_NAME_8616,
            text=f"{_VOID_POINTER_TYPE_NAME_8616}{self.name}",
            pointee=CallsitePointeeState8616.CONFLICTING,
        )

    def joined_with(self, other: CallsiteArgumentProof8616) -> CallsiteArgumentProof8616 | None:
        """Join two call sites' proofs of one argument; ``None`` on a class conflict.

        Equal proofs stay. Two pointer proofs agree on the class even when
        their pointees differ: the one specific pointee survives when the
        other site proved none, and different specific pointees leave the
        pointee to the callee (``void *``, final for any further site).
        Different classes, names, slot widths or scalar types are a conflict.
        """
        if (
            self.value_class is not other.value_class
            or operator.ne(self.width, other.width)
            or operator.ne(self.name, other.name)
        ):
            return None
        if self.value_class is not CallsiteArgumentClass8616.POINTER:
            return self if operator.eq(self.type_name, other.type_name) else None
        if (
            self.pointee is CallsitePointeeState8616.CONFLICTING
            or other.pointee is CallsitePointeeState8616.CONFLICTING
        ):
            return self._with_conflicting_pointee_8616()
        if self.pointee is CallsitePointeeState8616.UNDETERMINED:
            return other
        if other.pointee is CallsitePointeeState8616.UNDETERMINED:
            return self
        if operator.eq(self.type_name, other.type_name):
            return self
        return self._with_conflicting_pointee_8616()


@dataclasses.dataclass(frozen=True, )
class CallsiteDeclarationProof8616:
    """A callee declaration as one call site (or joined sites) of this function prove it."""

    name: str
    return_type: str
    arguments: tuple[CallsiteArgumentProof8616, ...]
    byte_census: StackByteCensus8616 | None = None

    @property
    def declaration(self) -> str:
        """Render the prototype declaration text."""
        if not self.arguments:
            return f"{self.return_type} {self.name}(void);"
        rendered: list[str] = []
        for argument in self.arguments:
            rendered.append(argument.render())
        return f"{self.return_type} {self.name}({', '.join(rendered)});"

    def joined_with(self, other: CallsiteDeclarationProof8616) -> CallsiteDeclarationProof8616 | None:
        """Join the proofs of two call sites; ``None`` on any disagreement."""
        if (
            operator.ne(self.name, other.name)
            or operator.ne(self.return_type, other.return_type)
            or operator.ne(len(self.arguments), len(other.arguments))
        ):
            return None
        joined: list[CallsiteArgumentProof8616] = []
        for mine, theirs in zip(self.arguments, other.arguments, strict=True):
            argument = mine.joined_with(theirs)
            if argument is None:
                return None
            joined.append(argument)
        return dataclasses.replace(self, arguments=tuple(joined))


@cython.dataclasses.dataclass()
class CallTargetIdentityStats8616:
    """Closed evidence loop for canonical direct-call identity materialization."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0


class _CallsiteReturnClass8616(Enum):
    """ABI-visible return classes proven by caller-side use."""

    UNKNOWN = "unknown"
    AX = "unsigned short"
    DX_AX = "unsigned long"


class CallsiteCResultKind8616(Enum):
    """Typed C result categories published by declaration Lowering."""

    VOID = "void"
    VALUE = "value"


@dataclasses.dataclass(frozen=True, )
class CallsiteCResultContract8616:
    """Final C result contract for one exactly resolved structured call."""

    kind: CallsiteCResultKind8616
    c_type: str


@cython.ccall
def _structured_root_8616(cfunc: object) -> object | None:
    """Return the current structured root from the angr C function boundary."""
    statements: object
    if cfunc is None:
        return None
    surface = cast(_CFunctionSurface8616, cfunc)
    try:
        statements = surface.statements
    except AttributeError:
        statements = None
    if statements is not None:
        return statements
    try:
        return surface.body
    except AttributeError:
        return None


@cython.ccall
def _call_name_8616(node: CFunctionCall) -> str | None:
    """Return a valid direct-call name from typed structured-call identity."""
    callee: object
    target = node.callee_target
    if isinstance(target, str) and _C_IDENTIFIER_RE_8616.fullmatch(target) is not None:
        return target
    callee = node.callee_func
    if callee is None:
        return None
    try:
        name = cast(_NamedFunctionSurface8616, callee).name
    except AttributeError:
        return None
    return name if isinstance(name, str) and _C_IDENTIFIER_RE_8616.fullmatch(name) is not None else None


@cython.ccall
def _typed_summary_map_8616(value: object) -> dict[cython.longlong, CallsiteSummary8616]:
    """Narrow dynamic codegen metadata to the owned typed summary contract."""
    if not isinstance(value, Mapping):
        return {}
    return {
        node_id: summary
        for node_id, summary in builtins.iter(value.items())
        if isinstance(node_id, int) and isinstance(summary, CallsiteSummary8616)
    }


def _summary_for_call_8616(
    project: object,
    node: CFunctionCall,
    summaries: Mapping[cython.longlong, CallsiteSummary8616],
) -> CallsiteSummary8616 | None:
    """Resolve exact identity or repeated summaries with one proven interface."""
    compatible: object
    exact: object
    exact = summaries.get(id(node))
    if exact is not None:
        return exact
    callsite_addr = _call_tag_addr_8616(node)
    matches: tuple[CallsiteSummary8616, ...] = (
        ()
        if not isinstance(callsite_addr, int)
        else tuple(summary for summary in builtins.iter(summaries.values()) if operator.eq(summary.callsite_addr, callsite_addr))
    )
    compatible = _compatible_summary_8616(matches)
    if compatible is not None:
        return compatible
    compatible = _callee_summary_8616(node, summaries)
    if compatible is not None:
        return compatible
    return _name_summary_8616(project, node, summaries)


@cython.ccall
def _name_summary_8616(
    project: object,
    node: CFunctionCall,
    summaries: Mapping[cython.longlong, CallsiteSummary8616],
) -> CallsiteSummary8616 | None:
    """Resolve a summary whose target's symbol name equals the call name."""
    call_name: object
    function: object
    summary: object
    call_name = _call_name_8616(node)
    if call_name is None:
        return None
    try:
        functions = cast(_ProjectSurface8616, project).kb.functions
    except AttributeError:
        return None
    target_matches: list[CallsiteSummary8616] = []
    for summary in summaries.values():
        if not isinstance(summary.target_addr, int):
            continue
        try:
            function = functions.function(addr=summary.target_addr, create=False)
        except (KeyError, TypeError):
            continue
        if function is None:
            continue
        try:
            target_name = cast(_AddressedFunctionSurface8616, function).name
        except AttributeError:
            continue
        if operator.eq(target_name, call_name):
            target_matches.append(summary)
    return _compatible_summary_8616(target_matches)


@cython.ccall
def _callsite_addr_8616(node: CFunctionCall) -> int | None:
    """Return one exact instruction address from a structured call."""
    callsite_addr = structured_callsite_addr_8616(node)
    return callsite_addr if isinstance(callsite_addr, int) else None


@cython.ccall
def _callsite_matches_summary_8616(
    project: object,
    node: CFunctionCall,
    summary: CallsiteSummary8616,
) -> cython.bint:
    """Match exact active or rebased instruction identity to one summary."""
    callsite_addr = _callsite_addr_8616(node)
    if operator.eq(callsite_addr, summary.callsite_addr):
        return True
    try:
        original_delta = cast(_ProjectSurface8616, project)._inertia_original_linear_delta
    except AttributeError:
        return False
    return (
        isinstance(callsite_addr, int)
        and isinstance(original_delta, int)
        and operator.eq(callsite_addr + original_delta, summary.callsite_addr)
    )


@cython.ccall
def _callee_addr_8616(node: CFunctionCall) -> int | None:
    """Return the explicit function-object address from a structured call."""
    callee: object
    callee = node.callee_func
    if callee is None:
        return None
    try:
        addr = cast(_AddressedFunctionSurface8616, callee).addr
    except AttributeError:
        return None
    return addr if isinstance(addr, int) else None


@cython.ccall
def _constant_register_indirect_target_addr_8616(
    project: object,
    node: CFunctionCall,
    summary: CallsiteSummary8616,
) -> int | None:
    """Return a proven near address from one constant register-call branch."""
    register_name: object
    target = node.callee_target
    target_source = summary.target_source
    target_value = target.value if isinstance(target, CConstant) else None
    register_name = _indirect_register_call_reg_name_8616(
        summary, node, target, target_source, target_value
    )
    if register_name is None:
        return None
    try:
        register_shape = cast(_ProjectSurface8616, project).arch.registers[register_name]
    except (AttributeError, KeyError, TypeError):
        return None
    if len(register_shape) < 2 or register_shape[1] != 2:
        return None
    # A matched indirect branch requires a numeric, in-range target above.
    normalized_target = normalize_x86_16_call_target_addr_8616(project, cast(int, target_value))
    return normalized_target if isinstance(normalized_target, int) else None


@cython.ccall
def _indirect_register_call_reg_name_8616(
    summary: CallsiteSummary8616,
    node: CFunctionCall,
    target: object,
    target_source: object,
    target_value: object,
) -> str | None:
    """Return the proven near-register name, or None when unproven."""
    if (
        summary.target_addr is not None
        or not isinstance(target_source, tuple)
        or len(target_source) != 2
        or target_source[0] != "reg"
        or not isinstance(target_source[1], str)
    ):
        return None
    if (
        not isinstance(target, CConstant)
        or not isinstance(target.type, SimTypePointer)
        or not isinstance(target_value, int)
        or not 0 <= target_value <= 0xFFFF
    ):
        return None
    if not isinstance(summary.arg_count, int) or operator.ne(summary.arg_count, len(
        tuple(cast(Sequence[object], node.args or ()))
    )):
        return None
    return target_source[1]


@cython.ccall
@cython.locals(storage_resolution=object)
def _storage_contract_return_decision_8616(
    project: object, target_addr: cython.longlong
) -> tuple[cython.bint, str | None]:
    """Resolve the storage-contract return lane: (decided, c_type)."""
    storage_resolution = function_storage_resolution_8616(
        project,
        target_addr,
    )
    if storage_resolution is None:
        return False, None
    if storage_resolution.contract is None:
        return True, None
    storage_return = storage_contract_return_type_8616(
        storage_resolution.contract,
        cast(_ProjectSurface8616, project).arch,
    )
    if storage_return.verdict is StorageSimTypeVerdict8616.REFUSED:
        return True, None
    if storage_return.accepted:
        return True, storage_return.c_type if isinstance(storage_return.c_type, str) else None
    return False, None


@cython.ccall
def _prototype_is_void_return_8616(project: object, target_addr: cython.longlong) -> cython.bint:
    """True when the target function's prototype declares a void return."""
    function: object
    try:
        function = cast(_ProjectSurface8616, project).kb.functions.function(
            addr=target_addr,
            create=False,
        )
        prototype = (
            cast(_PrototypeFunctionSurface8616, function).prototype
            if function is not None
            else None
        )
    except (AttributeError, KeyError, TypeError):
        prototype = None
    if isinstance(prototype, SimTypeFunction) and isinstance(prototype.returnty, SimTypeBottom):  # noqa: SIM102
        if prototype.returnty.label == "void":
            return True
    return False


@cython.ccall
def _call_tag_addr_8616(node: CFunctionCall) -> int | None:
    """Return the exact callsite instruction address recorded in node tags."""
    value: object
    key: object
    tags = node.tags
    callsite_addr = None
    if isinstance(tags, Mapping):
        for key in ("ins_addr", "insn_addr", "stmt_addr", "addr"):
            value = tags.get(key)
            if isinstance(value, int):
                callsite_addr = value
                break
    return callsite_addr


def _callee_summary_8616(
    node: CFunctionCall, summaries: Mapping[cython.longlong, CallsiteSummary8616]
) -> CallsiteSummary8616 | None:
    """Resolve a summary by the callee's exact target address."""
    callee: object
    callee = node.callee_func
    if callee is None:
        return None
    try:
        callee_addr = cast(_AddressedFunctionSurface8616, callee).addr
    except AttributeError:
        callee_addr = None
    if not isinstance(callee_addr, int):
        return None
    matches = tuple(summary for summary in builtins.iter(summaries.values()) if operator.eq(summary.target_addr, callee_addr))
    return _compatible_summary_8616(matches)


@cython.ccall
def canonicalize_callsite_target_identities_8616(
    project: object,
    codegen: object,
) -> cython.bint:
    """Rebind each exact callsite to its authoritative target function and name."""
    root: object
    summary: object
    node: object
    carrier = cast(_CodegenSurface8616, codegen)
    stats = CallTargetIdentityStats8616()
    carrier._inertia_call_target_identity_stats_8616 = stats
    try:
        cfunc = carrier.cfunc
        summaries = _typed_summary_map_8616(carrier._inertia_callsite_summaries)
    except AttributeError:
        return False
    root = _structured_root_8616(cfunc)
    if root is None or not summaries:
        return False
    try:
        functions = cast(_ProjectSurface8616, project).kb.functions
    except AttributeError:
        return False

    changed = False
    decisions: list[tuple[int | None, int | None, str]] = []
    for node in _iter_c_nodes_deep_8616(root):
        if not isinstance(node, CFunctionCall):
            continue
        summary = _summary_for_call_8616(project, node, summaries)
        if summary is None:
            continue
        changed = _canonicalize_call_identity_8616(
            project, functions, node, summary, stats, decisions
        ) or changed

    if os.environ.get("INERTIA_DEBUG_CALL_MATERIALIZATION"):
        _LOGGER.warning(
            "[call-target-identity] raw=%d normalized=%d classified=%d "
            "materialized=%d failed=%d decisions=%r",
            stats.raw_fact_count,
            stats.normalized_fact_count,
            stats.classified_fact_count,
            stats.materialized_count,
            stats.failure_count,
            tuple(decisions),
        )
    if stats.classified_fact_count > 0 and stats.materialized_count == 0:
        raise PipelineHardError(
            "classified canonical call targets were not materialized"
        )
    return changed


@cython.ccall
def _canonicalize_call_identity_8616(
    project: object,
    functions: _FunctionManagerSurface8616,
    node: CFunctionCall,
    summary: CallsiteSummary8616,
    stats: CallTargetIdentityStats8616,
    decisions: list[tuple[int | None, int | None, str]],
) -> cython.bint:
    """Rebind one call to its authoritative target identity; True when changed."""
    constant_target_addr: object
    constant_target_addr = _constant_register_indirect_target_addr_8616(
        project,
        node,
        summary,
    )
    authoritative_target_addr = (
        summary.target_addr
        if isinstance(summary.target_addr, int)
        else constant_target_addr
    )
    if not isinstance(authoritative_target_addr, int):
        return False
    stats.raw_fact_count += 1
    if not _callsite_matches_summary_8616(project, node, summary):
        stats.failure_count += 1
        decisions.append(
            (_callee_addr_8616(node), authoritative_target_addr, "callsite-mismatch")
        )
        return False
    current_addr = _callee_addr_8616(node)
    if constant_target_addr is None and current_addr != authoritative_target_addr:
        exact_far_target = (
            callsite_machine_frame_kind_8616(summary)
            is CallsiteMachineFrameKind8616.FAR
        )
        canonical_addr = (
            authoritative_target_addr
            if exact_far_target
            else normalize_x86_16_call_target_addr_8616(project, current_addr)
        )
        if canonical_addr != authoritative_target_addr:
            stats.failure_count += 1
            decisions.append((current_addr, authoritative_target_addr, "target-mismatch"))
            return False
    stats.normalized_fact_count += 1
    canonical_function, canonical_name, decision = _canonical_target_identity_8616(
        functions, node, current_addr, authoritative_target_addr
    )
    if (
        not isinstance(canonical_name, str)
        or _C_IDENTIFIER_RE_8616.fullmatch(canonical_name) is None
    ):
        stats.failure_count += 1
        decisions.append((current_addr, authoritative_target_addr, "name-missing"))
        return False
    if node.callee_func is canonical_function and operator.eq(node.callee_target, canonical_name):
        decisions.append((current_addr, authoritative_target_addr, "already-canonical"))
        return False
    stats.classified_fact_count += 1
    node.callee_func = canonical_function
    node.callee_target = canonical_name
    stats.materialized_count += 1
    decisions.append((current_addr, authoritative_target_addr, decision))
    return True


@cython.ccall
def _canonical_target_identity_8616(
    functions: _FunctionManagerSurface8616,
    node: CFunctionCall,
    current_addr: int | None,
    authoritative_target_addr: cython.longlong,
) -> tuple[Function | None, object, str]:
    """Resolve the canonical function object and name for a proven target."""
    canonical_function: Function | None
    try:
        canonical_function = functions.function(
            addr=authoritative_target_addr,
            create=False,
        )
    except (KeyError, TypeError):
        canonical_function = None
    if canonical_function is None:
        if current_addr == authoritative_target_addr:
            canonical_function = node.callee_func
        return canonical_function, f"sub_{authoritative_target_addr:x}", "materialized-generic"
    try:
        canonical_name = cast(
            _AddressedFunctionSurface8616,
            canonical_function,
        ).name
    except AttributeError:
        canonical_name = None
    return canonical_function, canonical_name, "materialized-function"


def _summary_arg_widths_8616(summary: CallsiteSummary8616) -> tuple[int, ...] | None:
    """Return exact logical argument widths or refuse an incomplete summary."""
    if not isinstance(summary.arg_count, int) or summary.arg_count < 0:
        return None
    logical = summary.logical_arg_widths
    if logical:
        normalized_logical = tuple(width for width in iter(logical) if isinstance(width, int) and width > 0)
        if operator.ne(len(normalized_logical), len(logical)):
            return None
        return normalized_logical
    widths = summary.arg_widths
    normalized_widths = tuple(width for width in iter(widths) if isinstance(width, int) and width > 0)
    if operator.ne(len(normalized_widths), summary.arg_count) or operator.ne(len(normalized_widths), len(widths)):
        return None
    return normalized_widths


@cython.ccall
def _scalar_decl_for_width_8616(
    width: cython.longlong,
    name: str,
    signedness: StorageTrialSignedness8616 = StorageTrialSignedness8616.UNSIGNED,
) -> str:
    """Render a target-width scalar argument declaration."""
    prefix = "" if signedness is StorageTrialSignedness8616.SIGNED else "unsigned "
    if width >= 4:
        return f"{prefix}long {name}"
    if width == 1:
        return f"{prefix}char {name}"
    return f"{prefix}short {name}"


@cython.ccall
def _argument_type_8616(argument: object, *, codegen: object | None = None) -> object:
    """Return the explicit or structured-reference argument type."""
    pointer_table_type: object
    if codegen is not None:
        pointer_table_type = callsite_pointer_table_argument_type_8616(codegen, argument)
        if pointer_table_type is not None:
            return pointer_table_type
    try:
        argument_type = cast(_TypedExpressionSurface8616, argument).type
    except AttributeError:
        argument_type = None
    if isinstance(argument, CUnaryOp) and argument.op == "Reference":
        try:
            referent_type = cast(_TypedExpressionSurface8616, argument.operand).type
        except AttributeError:
            referent_type = None
        if isinstance(referent_type, SimType) and isinstance(resolved_type_8616(referent_type), SimStruct):
            return SimTypePointer(referent_type)
        if isinstance(argument_type, SimTypePointer):
            return argument_type
        return SimTypePointer(referent_type if isinstance(referent_type, SimType) else SimTypeBottom())
    return argument_type


@cython.ccall
def _argument_proof_8616(
    codegen: object,
    argument: object,
    width: cython.longlong,
    index: cython.longlong,
    *,
    pointer_proven: cython.bint,
    signedness: StorageTrialSignedness8616 = StorageTrialSignedness8616.UNSIGNED,
) -> CallsiteArgumentProof8616:
    """Prove one argument's class from typed AST evidence, otherwise summary width."""
    argument_type = _argument_type_8616(argument, codegen=codegen)
    parameter_name = f"a{index}"
    if isinstance(argument_type, SimTypePointer):
        pointee = resolved_type_8616(argument_type.pts_to)
        if isinstance(pointee, SimStruct) and isinstance(pointee.name, str):
            type_name = f"struct {pointee.name} *"
            text = f"{type_name}{parameter_name}"
        else:
            type_name = cast(str, cast(SimType, argument_type).c_repr())
            text = cast(str, cast(SimType, argument_type).c_repr(name=parameter_name))
            if operator.eq(type_name, "void*"):
                type_name = _VOID_POINTER_TYPE_NAME_8616
        return CallsiteArgumentProof8616(
            CallsiteArgumentClass8616.POINTER,
            width,
            parameter_name,
            type_name,
            text,
        )
    if isinstance(argument_type, (SimTypeArray, SimTypeFixedSizeArray)):
        pointer_type = SimTypePointer(argument_type.elem_type)
        return CallsiteArgumentProof8616(
            CallsiteArgumentClass8616.POINTER,
            width,
            parameter_name,
            cast(str, pointer_type.c_repr()),
            cast(str, pointer_type.c_repr(name=parameter_name)),
        )
    if pointer_proven:
        return CallsiteArgumentProof8616(
            CallsiteArgumentClass8616.POINTER,
            width,
            parameter_name,
            _VOID_POINTER_TYPE_NAME_8616,
            f"{_VOID_POINTER_TYPE_NAME_8616}{parameter_name}",
            CallsitePointeeState8616.UNDETERMINED,
        )
    return CallsiteArgumentProof8616(
        CallsiteArgumentClass8616.VALUE,
        width,
        parameter_name,
        _scalar_decl_for_width_8616(width, "", signedness).strip(),
        _scalar_decl_for_width_8616(width, parameter_name, signedness),
    )


@cython.ccall
def _argument_forward_declarations_8616(codegen: object, argument: object) -> tuple[str, ...]:
    """Return file-scope tag declarations required by one typed argument."""
    argument_type = _argument_type_8616(argument, codegen=codegen)
    if not isinstance(argument_type, SimTypePointer):
        return ()
    pointee = resolved_type_8616(argument_type.pts_to)
    if not isinstance(pointee, SimStruct) or not isinstance(pointee.name, str):
        return ()
    if _C_IDENTIFIER_RE_8616.fullmatch(pointee.name) is None:
        return ()
    return (f"struct {pointee.name};",)


@cython.ccall
def _used_return_class_8616(
    summary: CallsiteSummary8616,
) -> _CallsiteReturnClass8616 | None:
    """Return a proven used-result class; unused results provide no evidence."""
    if summary.return_used is not True:
        return None
    if summary.return_shape == "dx_ax":
        return _CallsiteReturnClass8616.DX_AX
    if summary.return_register == "ax" or summary.return_shape == "ax":
        return _CallsiteReturnClass8616.AX
    return _CallsiteReturnClass8616.UNKNOWN


def _joined_return_type_8616(
    project: object,
    summary: CallsiteSummary8616,
    summaries: Sequence[CallsiteSummary8616],
) -> str | None:
    """Join caller-use evidence for one exact target or refuse ABI conflict."""
    evidence: object
    if isinstance(summary.target_addr, int):
        decided, storage_type = _storage_contract_return_decision_8616(project, summary.target_addr)
        if decided:
            return storage_type
        if _prototype_is_void_return_8616(project, summary.target_addr):
            return "void"
    evidence = (
        caller_return_use_evidence_by_addr_8616(project).get(summary.target_addr)
        if isinstance(summary.target_addr, int)
        else None
    )
    if os.environ.get("INERTIA_DEBUG_RETURN_TYPE_EVIDENCE") == "1":
        _LOGGER.warning(
            "callsite return declaration evidence: target=%s verdict=%s raw=%d classified=%d "
            "materialized=%d failures=%d",
            hex(summary.target_addr) if isinstance(summary.target_addr, int) else None,
            evidence.verdict.value if evidence is not None else "missing",
            evidence.raw_fact_count if evidence is not None else 0,
            evidence.classified_fact_count if evidence is not None else 0,
            evidence.materialized_count if evidence is not None else 0,
            evidence.failure_count if evidence is not None else 0,
        )
    if evidence is not None and isinstance(summary.target_addr, int) and caller_return_use_evidence_proves_unused_8616(evidence):
        void_evidence = collect_unobserved_callee_void_evidence_8616(project, summary.target_addr)
        return "void" if void_evidence.proves_void else "int"

    if isinstance(summary.target_addr, int):
        related = tuple(candidate for candidate in iter(summaries) if operator.eq(candidate.target_addr, summary.target_addr))
    else:
        related = (summary,)
    used_classes = {
        return_class
        for candidate in iter(related)
        if (return_class := _used_return_class_8616(candidate)) is not None
    }
    if _CallsiteReturnClass8616.UNKNOWN in used_classes or len(used_classes) > 1:
        return None
    if not used_classes:
        return "int"
    return next(iter(used_classes)).value


@cython.ccall
def _declaration_interface_8616(
    summary: CallsiteSummary8616,
) -> _CallsiteDeclarationInterface8616 | None:
    """Return the declaration contract or refuse incomplete argument evidence."""
    widths: object
    widths = _summary_arg_widths_8616(summary)
    if widths is None:
        return None
    return _CallsiteDeclarationInterface8616(
        target_addr=summary.target_addr,
        argument_widths=widths,
        stack_probe_helper=summary.stack_probe_helper,
    )


@cython.ccall
def _compatible_summary_8616(
    summaries: Sequence[CallsiteSummary8616],
) -> CallsiteSummary8616 | None:
    """Return one representative only when every summary proves one interface."""
    expected: object
    summary: object
    if not summaries:
        return None
    first = summaries[0]
    expected = _declaration_interface_8616(first)
    if expected is None:
        return None
    for summary in summaries[1:]:
        if operator.ne(_declaration_interface_8616(summary), expected):
            return None
    return first



@cython.ccall
@cython.locals(call_name=object, declaration=object, probe_declaration=object, probe_name=object)
def _process_callsite_declaration_8616(
    project: object,
    codegen: object,
    node: CFunctionCall,
    summary: CallsiteSummary8616 | None,
    all_summaries: tuple[CallsiteSummary8616, ...],
    result_contracts: dict[int, CallsiteCResultContract8616],
    desired_by_name: dict[str, str],
    proofs_by_name: dict[str, CallsiteDeclarationProof8616],
    fallback_declarations_by_name: dict[str, set[str]],
    required_forward_decls: set[str],
    ambiguous_names: set[str],
) -> cython.longlong:
    """Process one resolved call; returns 1 when a summary was consumed."""
    proof: CallsiteDeclarationProof8616 | None
    if summary is not None and summary.stack_probe_helper:
        probe_name = _call_name_8616(node)
        probe_declaration = (
            preferred_known_helper_signature_decl(probe_name)
            if probe_name is not None
            else None
        )
        if probe_declaration is None:
            return 0
        # Probe helpers stay emitted as real calls; their declaration is the
        # exact owned ABI entry, never caller-use inference.
        _record_call_declaration_8616(
            codegen, node, summary, probe_declaration, None, None, None,
            desired_by_name, proofs_by_name, fallback_declarations_by_name,
            required_forward_decls, ambiguous_names,
        )
        return 1
    if summary is None:
        _debug_callsite_unmatched_8616(node)
        return 0
    _debug_callsite_declaration_evidence_8616(node, summary)
    call_name = _call_name_8616(node)
    if call_name is not None and is_lowered_runtime_macro_8616(call_name):
        return 1
    return_type = _call_return_contract_8616(
        project, summary, call_name, all_summaries, result_contracts
    )
    declaration, runtime_declaration, proof = _select_call_declaration_8616(
        project, codegen, node, summary, call_name, return_type
    )
    if declaration is None:
        _debug_callsite_declaration_refused_8616(node, summary)
        return 1
    _record_call_declaration_8616(
        codegen,
        node,
        summary,
        declaration,
        runtime_declaration,
        return_type,
        proof,
        desired_by_name,
        proofs_by_name,
        fallback_declarations_by_name,
        required_forward_decls,
        ambiguous_names,
    )
    return 1


@cython.ccall
def _debug_callsite_unmatched_8616(node: CFunctionCall) -> None:
    """Emit the unmatched-callsite diagnostic when enabled."""
    if os.environ.get("INERTIA_DEBUG_CALLSITE_PROTOTYPE_DECLS") == "1":
        _LOGGER.warning(
            "callsite declaration unmatched: name=%s callsite=%s callee=%s",
            _call_name_8616(node),
            _callsite_addr_8616(node),
            _callee_addr_8616(node),
        )


@cython.ccall
def _debug_callsite_declaration_evidence_8616(node: CFunctionCall, summary: CallsiteSummary8616) -> None:
    """Emit the per-callsite evidence diagnostic when enabled."""
    if os.environ.get("INERTIA_DEBUG_CALLSITE_PROTOTYPE_DECLS") == "1":
        _LOGGER.warning(
            "callsite declaration evidence: name=%s callsite=%#x target=%s "
            "arg_count=%s arg_widths=%s logical_widths=%s return_register=%s "
            "return_used=%s return_shape=%s",
            _call_name_8616(node),
            summary.callsite_addr,
            None if summary.target_addr is None else hex(summary.target_addr),
            summary.arg_count,
            summary.arg_widths,
            summary.logical_arg_widths,
            summary.return_register,
            summary.return_used,
            summary.return_shape,
        )


@cython.ccall
def _debug_callsite_declaration_refused_8616(node: CFunctionCall, summary: CallsiteSummary8616) -> None:
    """Emit the refused-declaration diagnostic when enabled."""
    if os.environ.get("INERTIA_DEBUG_CALLSITE_PROTOTYPE_DECLS") == "1":
        _LOGGER.warning(
            "callsite declaration refused: callsite=%#x name=%s args=%d widths=%s",
            summary.callsite_addr,
            _call_name_8616(node),
            len(tuple(cast(Sequence[object], node.args or ()))),
            _summary_arg_widths_8616(summary),
        )


@cython.ccall
def _call_return_contract_8616(
    project: object,
    summary: CallsiteSummary8616,
    call_name: str | None,
    all_summaries: tuple[CallsiteSummary8616, ...],
    result_contracts: dict[int, CallsiteCResultContract8616],
) -> str | None:
    """Join the call's return type and record the result contract."""
    return_type: object
    inferred_return_type = _joined_return_type_8616(project, summary, all_summaries)
    return_type = (
        KNOWN_EXTERNAL_RETURN_TYPES_8616.get(call_name, inferred_return_type)
        if call_name is not None
        else inferred_return_type
    )
    if return_type is not None:
        result_contracts[summary.callsite_addr] = CallsiteCResultContract8616(
            kind=(
                CallsiteCResultKind8616.VOID
                if return_type == "void"
                else CallsiteCResultKind8616.VALUE
            ),
            c_type=return_type,
        )
    return return_type


@cython.ccall
def _debug_callsite_no_declarations_8616(
    call_count: cython.longlong,
    summaries: Mapping[cython.longlong, CallsiteSummary8616],
    matched_count: cython.longlong,
    existing: tuple[str, ...],
    ambiguous_names: set[str],
) -> None:
    """Emit the no-declarations diagnostic when enabled."""
    if os.environ.get("INERTIA_DEBUG_CALLSITE_PROTOTYPE_DECLS") == "1":
        _LOGGER.warning(
            "callsite declaration lowering produced no declarations: "
            "calls=%d summaries=%d matched=%d existing=%d ambiguous=%s",
            call_count,
            len(summaries),
            matched_count,
            len(existing),
            tuple(sorted(ambiguous_names)),
        )


@cython.ccall
@cython.locals(declaration=object, inferred_declaration=object)
def _select_call_declaration_8616(
    project: object,
    codegen: object,
    node: CFunctionCall,
    summary: CallsiteSummary8616,
    call_name: str | None,
    return_type: str | None,
) -> tuple[str | None, str | None, CallsiteDeclarationProof8616 | None]:
    """Choose the declaration for one call; also returns the runtime decl and proof.

    The proof is the call site's typed declaration and is ``None`` unless the
    chosen declaration is exactly its rendering.
    """
    proof: CallsiteDeclarationProof8616 | None
    runtime_declaration = (
        runtime_helper_declaration_8616(call_name, _project_c_target_8616(project))
        if call_name is not None
        else None
    )
    known_helper_declaration = (
        preferred_known_helper_signature_decl(call_name)
        if call_name is not None
        else None
    )
    abi_declaration = dos_interrupt_prototype_declaration_8616(call_name)
    proof = (
        _declaration_proof_8616(project, codegen, node, summary, return_type)
        if return_type is not None
        else None
    )
    inferred_declaration = None if proof is None else proof.declaration
    declaration = (
        inferred_declaration
        if inferred_declaration is not None and _has_typed_aggregate_pointer_argument_8616(node)
        else abi_declaration or runtime_declaration or known_helper_declaration
    )
    if (
        isinstance(known_helper_declaration, str)
        and operator.eq(declaration, known_helper_declaration)
        and isinstance(call_name, str)
        and call_name
        and operator.ne(_declaration_name_8616(known_helper_declaration), call_name)
    ):
        declaration = _declaration_with_call_name_8616(known_helper_declaration, call_name)
    if declaration is None and return_type is not None:
        byte_inputs = proof is not None and proof.byte_census is not None
        declaration = inferred_declaration if summary.logical_arg_widths or byte_inputs else None
        if declaration is None:
            declaration = (
                _program_arity_fallback_decl_8616(
                    project,
                    summary,
                    call_name,
                    return_type,
                )
                if call_name is not None
                else None
            )
        if declaration is None:
            declaration = inferred_declaration
    if declaration is None or proof is None or operator.ne(declaration, inferred_declaration):
        return declaration, runtime_declaration, None
    return declaration, runtime_declaration, proof


@cython.ccall
@cython.locals(argument=object, name=object, previous=object)
def _record_call_declaration_8616(
    codegen: object,
    node: CFunctionCall,
    summary: CallsiteSummary8616,
    declaration: str,
    runtime_declaration: str | None,
    return_type: str | None,
    proof: CallsiteDeclarationProof8616 | None,
    desired_by_name: dict[str, str],
    proofs_by_name: dict[str, CallsiteDeclarationProof8616],
    fallback_declarations_by_name: dict[str, set[str]],
    required_forward_decls: set[str],
    ambiguous_names: set[str],
) -> None:
    """Record one call's declaration, forward decls, and conflicts.

    ``proof`` is the call site's typed declaration (``None`` for runtime,
    known-helper and probe declarations). Two call sites of one name whose
    renderings differ keep one declaration only while their proofs join.
    """
    joined: CallsiteDeclarationProof8616 | None
    for argument in tuple(cast(Sequence[object], node.args or ())):
        required_forward_decls.update(_argument_forward_declarations_8616(codegen, argument))
    name = _declaration_name_8616(declaration)
    if name is None or name in ambiguous_names:
        return
    if runtime_declaration is None and return_type is not None:
        fallback_declarations_by_name.setdefault(name, set()).add(f"{return_type} {name}();")
    previous = desired_by_name.get(name)
    if previous is not None and operator.ne(previous, declaration):
        joined = _joined_declaration_proof_8616(proofs_by_name.get(name), proof)
        if joined is not None:
            if os.environ.get("INERTIA_DEBUG_CALLSITE_PROTOTYPE_DECLS") == "1":
                _LOGGER.warning(
                    "callsite declaration joined: name=%s previous=%s current=%s joined=%s callsite=%#x",
                    name,
                    previous,
                    declaration,
                    joined.declaration,
                    summary.callsite_addr,
                )
            desired_by_name[name] = joined.declaration
            proofs_by_name[name] = joined
            return
        if os.environ.get("INERTIA_DEBUG_CALLSITE_PROTOTYPE_DECLS") == "1":
            _LOGGER.warning(
                "callsite declaration conflict: name=%s previous=%s current=%s callsite=%#x",
                name,
                previous,
                declaration,
                summary.callsite_addr,
            )
        desired_by_name.pop(name, None)
        ambiguous_names.add(name)
        return
    desired_by_name[name] = declaration
    if proof is not None:
        proofs_by_name[name] = proof


@cython.ccall
def _joined_declaration_proof_8616(
    previous: CallsiteDeclarationProof8616 | None, current: CallsiteDeclarationProof8616 | None,
) -> CallsiteDeclarationProof8616 | None:
    """Join two call sites' proofs of one name; ``None`` when either is unproven."""
    if previous is None or current is None:
        return None
    return previous.joined_with(current)


@cython.ccall
def _debug_callsite_lowering_unavailable_8616(
    root: object,
    summaries: Mapping[cython.longlong, CallsiteSummary8616],
    inventory: Mapping[cython.longlong, CallsiteSummary8616],
) -> None:
    """Emit the lowering-unavailable diagnostic when enabled."""
    if os.environ.get("INERTIA_DEBUG_CALLSITE_PROTOTYPE_DECLS") == "1":
        _LOGGER.warning(
            "callsite declaration lowering unavailable: root=%s summaries=%d inventory=%d",
            root is not None,
            len(summaries),
            len(inventory),
        )


def _resolved_call_summary_pairs_8616(
    project: object,
    root: object,
    summaries: Mapping[cython.longlong, CallsiteSummary8616],
    inventory: Mapping[cython.longlong, CallsiteSummary8616],
) -> list[tuple[CFunctionCall, CallsiteSummary8616 | None]]:
    """Resolve every structured call to its summary when provable."""
    summary: object
    node: object
    call_nodes = tuple(node for node in builtins.iter(_iter_c_nodes_deep_8616(root)) if isinstance(node, CFunctionCall))
    resolved_calls: list[tuple[CFunctionCall, CallsiteSummary8616 | None]] = []
    for node in call_nodes:
        summary = _summary_for_call_8616(project, node, summaries)
        if summary is None:
            summary = _summary_for_call_8616(project, node, inventory)
        resolved_calls.append((node, summary))
    return resolved_calls


def _call_name_sets_8616(
    resolved_calls: list[tuple[CFunctionCall, CallsiteSummary8616 | None]],
) -> tuple[frozenset[str], frozenset[str]]:
    """Return (active call names, obsolete numeric sub_ names)."""
    active_call_names = frozenset(
        name for node, _summary in iter(resolved_calls) if (name := _call_name_8616(node)) is not None
    )
    obsolete_numeric_names = frozenset(
        numeric_name
        for node, summary in iter(resolved_calls)
        if summary is not None and isinstance(summary.target_addr, int)
        and (numeric_name := f"sub_{summary.target_addr:x}") not in active_call_names
        and operator.ne(_call_name_8616(node), numeric_name)
    )
    return active_call_names, obsolete_numeric_names


@cython.ccall
def _resolve_ambiguous_declarations_8616(
    desired_by_name: dict[str, str],
    fallback_declarations_by_name: dict[str, set[str]],
    ambiguous_names: set[str],
) -> None:
    """Re-admit ambiguous names only when one fallback spelling survives."""
    fallback_declarations: object
    name: object
    for name in ambiguous_names:
        fallback_declarations = fallback_declarations_by_name.get(name, set())
        if len(fallback_declarations) == 1:
            desired_by_name[name] = next(iter(fallback_declarations))


def _merge_prototype_declarations_8616(
    existing: tuple[str, ...],
    desired_by_name: dict[str, str],
    obsolete_numeric_names: frozenset[str],
    required_forward_decls: set[str],
) -> tuple[str, ...]:
    """Merge desired declarations into the existing surface deterministically."""
    desired: object
    name: object
    declaration: object
    merged: list[str] = []
    materialized_names: set[str] = set()
    for declaration in existing:
        name = _declaration_name_8616(declaration)
        if name in obsolete_numeric_names:
            continue
        desired = desired_by_name.get(name or "")
        if desired is None:
            merged.append(declaration)
            continue
        if name is not None and name not in materialized_names:
            merged.append(desired)
            materialized_names.add(name)
    for name, declaration in desired_by_name.items():
        if name not in materialized_names:
            merged.append(declaration)
            materialized_names.add(name)
    ordered_forward_decls = tuple(sorted(required_forward_decls))
    return (
        *ordered_forward_decls,
        *(declaration for declaration in iter(merged) if declaration not in required_forward_decls),
    )


def _scalar_storage_compatible_8616(contract: FunctionStorageContract8616 | None) -> cython.bint:
    """Permit C scalar interpretation only for independently proven value storage."""
    return contract is None or all(
        slot.value_class is StorageTrialValueClass8616.VALUE
        for slot in iter(tuple(contract.inputs) + tuple(output for output in iter(contract.outputs) if output.role is StorageTrialRole8616.RETURN))
    )


def _scalar_return_width_8616(contract: FunctionStorageContract8616 | None) -> int | None:
    """Retain the physical width of an already proven scalar return slot."""
    if contract is None:
        return None
    returns = tuple(slot for slot in iter(contract.outputs) if slot.role is StorageTrialRole8616.RETURN)
    return returns[0].width if len(returns) == 1 else None


@cython.locals(prototype=object, transported=object)
def _scalar_declaration_types_8616(
    project: object, target: int | None, widths: tuple[int, ...], return_type: str, name: str, return_width: int | None,
) -> tuple[tuple[StorageTrialSignedness8616, ...], str, tuple[str, ...] | None] | None:
    """Consume exact-arity scalar snapshots without overriding pointer storage."""
    scalar_signedness = tuple(StorageTrialSignedness8616.UNSIGNED for _ in iter(widths))
    spellings = None
    if type(target) is int:
        transported = current_scalar_interface_8616(project, target)
        if transported is not None and operator.ne(tuple(item.width for item in iter(transported.arguments)), widths):
            return None
        prototype = authoritative_function_prototype_for_address_8616(project, target, argument_count=len(widths))
        if prototype is None:
            try:
                function = cast(_ProjectSurface8616, project).kb.functions.function(addr=target, create=False)
            except AttributeError:
                function = None
            prototype = authoritative_function_prototype_8616(project, function, argument_count=len(widths))
        if prototype is not None and all(isinstance(item, (SimTypeInt, SimTypeChar)) for item in iter(prototype.args)):
            if prototype.variadic or any(operator.ne(item.size, width * 8) for item, width in builtins.iter(zip(prototype.args, widths, strict=True))):
                return None
            if isinstance(prototype.returnty, (SimTypeInt, SimTypeChar)):
                if return_width is not None and operator.ne(prototype.returnty.size, return_width * 8):
                    return None
                return_type = prototype.returnty.c_repr()
            if any(callee_pointer_argument_is_proven_8616(project, name, index) for index in range(len(widths))):
                return None
            spellings = tuple(item.c_repr() for item in iter(prototype.args))
            scalar_signedness = tuple(
                StorageTrialSignedness8616.SIGNED
                if cast(SimTypeInt | SimTypeChar, item).signed
                else StorageTrialSignedness8616.UNSIGNED
                for item in iter(prototype.args)
            )
    return scalar_signedness, return_type, spellings


@dataclasses.dataclass(frozen=True)
class _DeclarationSlots8616:
    """Keep machine storage distinct from the bytes observed by the callee."""

    widths: tuple[int, ...]
    storage_contract: FunctionStorageContract8616 | None = None
    byte_census: StackByteCensus8616 | None = None

    @property
    def value_widths(self) -> tuple[int, ...]:
        """Only independent callee input evidence can narrow a scalar."""
        return self.widths if self.byte_census is None else (1,) * len(self.widths)


def _declaration_slots_8616(
    project: object, codegen: object, node: CFunctionCall, summary: CallsiteSummary8616,
) -> _DeclarationSlots8616 | None:
    """Honor resolved storage, then require a closed census of observed callers."""
    storage_resolution: FunctionStorageResolution8616 | None
    binding: CallsiteStorageBinding8616 | None
    if isinstance(summary.target_addr, int):
        storage_resolution = function_storage_resolution_8616(project, summary.target_addr)
        if storage_resolution is not None:
            contract = storage_resolution.contract
            if contract is None:
                return None
            binding = accepted_callsite_storage_binding_8616(project, summary.target_addr, summary.callsite_addr)
            if binding is None:
                return None
            return _DeclarationSlots8616(tuple(slot.width for slot in iter(contract.inputs)), contract)
        evidence = collect_callee_argument_width_evidence_8616(project, summary.target_addr)
        if evidence.raw_fact_count > 0:
            if evidence.closes_census:
                widths = evidence.argument_widths
                return None if widths is None else _DeclarationSlots8616(widths)
            byte_census = prove_stack_byte_census_8616(
                project, codegen, node, summary, evidence.required_count_evidence,
            )
            if byte_census is None:
                return None
            return _DeclarationSlots8616(byte_census.slot_widths, byte_census=byte_census)
    widths = _summary_arg_widths_8616(summary)
    return None if widths is None else _DeclarationSlots8616(widths)


def _declaration_proof_8616(
    project: object,
    codegen: object,
    node: CFunctionCall,
    summary: CallsiteSummary8616,
    return_type: str,
) -> CallsiteDeclarationProof8616 | None:
    """Prove one call site's declaration when name, arity, widths, and arguments agree."""
    scalar_spellings: tuple[str, ...] | None
    scalar_types: tuple[tuple[StorageTrialSignedness8616, ...], str, tuple[str, ...] | None] | None
    name = _call_name_8616(node)
    slots = _declaration_slots_8616(project, codegen, node, summary)
    if slots is None or name is None:
        return None
    widths, storage_contract, byte_census = slots.widths, slots.storage_contract, slots.byte_census
    arguments = tuple(cast(Sequence[object], node.args or ()))
    if operator.ne(len(arguments), len(widths)):
        return None
    scalar_types = _scalar_declaration_types_8616(
        project, summary.target_addr if _scalar_storage_compatible_8616(storage_contract) else None,
        slots.value_widths,
        return_type, name, _scalar_return_width_8616(storage_contract),
    )
    if scalar_types is None:
        return None
    scalar_signedness, return_type, scalar_spellings = scalar_types
    if not isinstance(name, str) or not isinstance(return_type, str):
        return None
    if byte_census is not None:
        if any(callee_pointer_argument_is_proven_8616(project, name, index) for index in range(len(widths))):
            return None
        if scalar_spellings is None:
            scalar_spellings = tuple(
                _scalar_decl_for_width_8616(1, "", signedness).strip() for signedness in scalar_signedness
            )
    proven: list[CallsiteArgumentProof8616] = []
    for index, (argument, width) in enumerate(zip(arguments, widths, strict=True)):
        proven.append(
            _call_argument_proof_8616(
                project,
                codegen,
                argument,
                width,
                index,
                name,
                storage_contract,
                scalar_signedness,
                scalar_spellings,
            )
        )
    return CallsiteDeclarationProof8616(name, return_type, tuple(proven), byte_census)


@cython.ccall
def _call_argument_proof_8616(
    project: object,
    codegen: object,
    argument: object,
    width: cython.longlong,
    index: cython.longlong,
    name: str,
    storage_contract: FunctionStorageContract8616 | None,
    scalar_signedness: tuple[StorageTrialSignedness8616, ...],
    scalar_spellings: tuple[str, ...] | None,
) -> CallsiteArgumentProof8616:
    """Prove one call argument from an authoritative scalar spelling or the typed AST."""
    spelling: str
    if scalar_spellings is not None:
        spelling = scalar_spellings[index]
        return CallsiteArgumentProof8616(
            CallsiteArgumentClass8616.VALUE,
            width,
            f"a{index}",
            spelling,
            f"{spelling} a{index}",
        )
    return _argument_proof_8616(
        codegen,
        argument,
        width,
        index,
        pointer_proven=(
            storage_contract.inputs[index].value_class is StorageTrialValueClass8616.POINTER
            if storage_contract is not None
            else callee_pointer_argument_is_proven_8616(project, name, index)
        ),
        signedness=(
            storage_contract.inputs[index].signedness
            if storage_contract is not None
            else scalar_signedness[index]
        ),
    )


@cython.ccall
def _prototype_decl_8616(
    project: object,
    codegen: object,
    node: CFunctionCall,
    summary: CallsiteSummary8616,
    return_type: str,
) -> str | None:
    """Build one declaration when name, arity, widths, and arguments agree."""
    proof = _declaration_proof_8616(project, codegen, node, summary, return_type)
    return None if proof is None else proof.declaration


@cython.ccall
def _has_typed_aggregate_pointer_argument_8616(node: CFunctionCall) -> cython.bint:
    """Prefer inferred declarations when a call carries a proven struct pointer."""
    argument: object
    for argument in tuple(cast(Sequence[object], node.args or ())):
        try:
            argument_type = cast(_TypedExpressionSurface8616, argument).type
        except AttributeError:
            continue
        if not isinstance(argument_type, SimTypePointer):
            continue
        if isinstance(argument_type.pts_to, SimStruct):
            return True
    return False


@cython.ccall
def _program_arity_fallback_decl_8616(
    project: object,
    summary: CallsiteSummary8616,
    name: str,
    return_type: str,
) -> str | None:
    """Return an unprototyped declaration for a discovered but open arity census."""
    if not isinstance(summary.target_addr, int):
        return None
    width_evidence = collect_callee_argument_width_evidence_8616(
        project,
        summary.target_addr,
    )
    evidence = width_evidence.required_count_evidence
    if evidence.raw_fact_count <= 0 or evidence.closes_census:
        return None
    return f"{return_type} {name}();"


@cython.ccall
def _declaration_name_8616(declaration: str) -> str | None:
    """Return the outer function name from a generated C declaration."""
    match: object
    match = _DECLARATION_NAME_RE_8616.match(declaration)
    return match.group("name") if match is not None else None


@cython.ccall
def _declaration_with_call_name_8616(declaration: str, call_name: str) -> str:
    """Spell a known helper declaration with the emitted call identifier."""
    match: object
    match = _DECLARATION_NAME_RE_8616.match(declaration)
    if match is None:
        return declaration
    return (
        declaration[: match.start("name")]
        + call_name
        + declaration[match.end("name") :]
    )


@cython.ccall
def _project_c_target_8616(project: object) -> str | None:
    """Return the configured generated-C target from the project policy."""
    try:
        target = cast(_TargetProjectSurface8616, project)._inertia_c_target
    except AttributeError:
        return None
    return target if isinstance(target, str) else None


def materialize_callsite_prototype_declarations_8616(project: object, codegen: object) -> cython.bint:
    """Store evidence-backed declaration metadata for current direct calls.

    This pass deliberately does not assign ``callee.prototype``. It runs after
    call-producing structuring passes, where semantic prototype mutation can
    invalidate an already materialized return call.
    """
    root: object
    summary: object
    node: object
    surface = cast(_CodegenSurface8616, codegen)
    try:
        root = _structured_root_8616(surface.cfunc)
        summaries = _typed_summary_map_8616(surface._inertia_callsite_summaries)
    except AttributeError:
        return False
    inventory = callsite_summary_inventory_8616(codegen)
    all_summaries = tuple({summary.callsite_addr: summary for summary in iter(tuple(summaries.values()) + tuple(inventory.values()))}.values())
    if root is None or not all_summaries:
        _debug_callsite_lowering_unavailable_8616(root, summaries, inventory)
        return False
    resolved_calls = _resolved_call_summary_pairs_8616(project, root, summaries, inventory)
    _active_call_names, obsolete_numeric_names = _call_name_sets_8616(resolved_calls)
    materialize_callsite_pointer_table_types_8616(
        project,
        codegen,
        ((node, summary) for node, summary in iter(resolved_calls) if summary is not None and not summary.stack_probe_helper),
    )
    existing = get_codegen_sequence_attr(codegen, surface.cfunc, "_inertia_callsite_prototype_decls")
    desired_by_name: dict[str, str] = {}
    proofs_by_name: dict[str, CallsiteDeclarationProof8616] = {}
    fallback_declarations_by_name: dict[str, set[str]] = {}
    required_forward_decls: set[str] = set()
    ambiguous_names: set[str] = set()
    result_contracts: dict[cython.longlong, CallsiteCResultContract8616] = {}
    call_count = 0
    matched_count = 0
    for node, summary in resolved_calls:
        call_count += 1
        matched_count += _process_callsite_declaration_8616(
            project,
            codegen,
            node,
            summary,
            all_summaries,
            result_contracts,
            desired_by_name,
            proofs_by_name,
            fallback_declarations_by_name,
            required_forward_decls,
            ambiguous_names,
        )
    _resolve_ambiguous_declarations_8616(
        desired_by_name, fallback_declarations_by_name, ambiguous_names
    )
    surface._inertia_callsite_c_result_contracts_8616 = result_contracts
    if not desired_by_name:
        _debug_callsite_no_declarations_8616(
            call_count, summaries, matched_count, existing, ambiguous_names
        )
        return False
    merged_tuple = _merge_prototype_declarations_8616(
        existing, desired_by_name, obsolete_numeric_names, required_forward_decls
    )
    if merged_tuple == existing:
        return False
    if os.environ.get("INERTIA_DEBUG_CALLSITE_PROTOTYPE_DECLS") == "1":
        _LOGGER.warning(
            "callsite declaration lowering materialized: calls=%d summaries=%d matched=%d declarations=%s",
            call_count,
            len(summaries),
            matched_count,
            tuple(desired_by_name.values()),
        )
    set_codegen_sequence_attr(
        codegen,
        surface.cfunc,
        "_inertia_callsite_prototype_decls",
        merged_tuple,
    )
    return True
