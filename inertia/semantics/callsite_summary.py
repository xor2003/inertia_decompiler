# cython: language_level=3, infer_types=True
"""Layer: Recovery metadata.

Responsibility: summarize recovered callsite targets, pushes, and return-shape facts.
Forbidden: deriving call semantics from source/COD text or repairing emitted calls.

Package ownership contract (canonical inertia/semantics package):
Layer: Semantics.
Owns instruction effects, flags, branch meaning, and expression interpretation.
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite,
postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import builtins
import contextlib
import dataclasses
import logging
import operator
import os
import typing
from collections.abc import Callable, Collection, Generator, Iterable, Sequence
from dataclasses import asdict, field, replace
from enum import Enum, StrEnum
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, Protocol, cast

import cython
from angr.knowledge_plugins.functions.function import PrototypeSource
from angr.sim_type import SimTypeBottom, SimTypeFunction
from capstone.x86_const import X86_INS_LCALL, X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from inertia.alias.callsite_stack_merge import (
    CallsitePredecessorStackMerge8616,
    CallsitePushTrace8616,
    CallsiteRegisterJoinTrace8616,
    merge_callsite_predecessor_stack_traces_8616,
    merge_callsite_register_join_traces_8616,
)
from inertia.alias.partial_register_address_break import (
    collect_partial_register_address_break_8616,
)
from inertia.alias.register_reaching_source import (
    RegisterReachingSourceResult8616,
    RegisterReachingSourceVerdict8616,
)
from inertia.frontend.x86_16.frontend_block_inventory import (
    decoded_block_instructions_8616,
    decoded_function_instructions_8616,
)
from inertia.frontend.x86_16.frontend_caller_return_use_program import (
    CallerReturnUseProgramEvidence8616,
    build_caller_return_use_program_evidence_8616,
    current_caller_return_use_program_evidence_8616,
    use_caller_return_use_program_evidence_8616,
)
from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    DecodedDirectCallsiteIndex8616,
    DecodedFarCallTarget8616,
)
from inertia.frontend.x86_16.frontend_instruction_kinds import is_x86_16_call_mnemonic_8616
from inertia.frontend.x86_16.stack_helpers import far_linear_target_8616
from inertia.lowering.analysis_helpers import (
    CallTargetSeed,
    collect_neighbor_call_targets,
    resolve_direct_call_target_from_block,
)
from inertia.pipeline.errors import PipelineHardError
from inertia.semantics.call_register_effects import (
    MSC16_CALLEE_SAVED_GENERAL_REGISTERS_8616,
    MSC16_CALLER_SAVED_GENERAL_REGISTERS_8616,
)
from inertia.semantics.callsite_summary_request import (
    CallsiteCleanupProjectRole8616,
    CallsiteSummaryRequestCache8616,
)
from inertia.semantics.compiler_helpers import (
    identify_x86_16_compiler_helper_at_8616,
    is_x86_16_registered_stack_probe_target_8616,
    is_x86_16_stack_probe_name_8616,
)
from inertia.semantics.register_value_preservation import (
    AxValueView8616,
    ByteReturnExtensionKind8616,
    decoded_ax_read_view_8616,
    decoded_byte_return_extension_8616,
    decoded_instruction_leaves_register_untouched_8616,
    decoded_instruction_preserves_register_value_8616,
    decoded_instruction_self_clears_register_8616,
    register_value_family_8616,
)
from inertia.semantics.terminal_stack_cleanup import (
    TerminalReturnFrameKind8616,
    TerminalStackCleanupEvidence8616,
    terminal_stack_cleanup_at_address_8616,
)

from .callee_name_normalization import normalize_callee_name_8616
from .caller_return_use_contracts import (
    CallerReturnUseEvidence8616,
    CallerReturnUseFact8616,
    CallerReturnUseVerdict8616,
    CallsiteReturnUseKind8616,
)
from .callsite_register_provenance import recover_callsite_register_source_8616
from .callsite_target_inventory import CallsiteTargetInventory8616
from .helper_abi import (
    known_helper_is_variadic_8616 as _catalog_helper_is_variadic_8616,
)
from .helper_abi import (
    known_helper_logical_argument_widths_8616,
)

if TYPE_CHECKING:
    from inertia.alias.partial_register_address_break import PartialRegisterAddressBreakEvidence8616

__all__ = [
    "CallerReturnUseEvidence8616",
    "CallerReturnUseFact8616",
    "CallerReturnUseVerdict8616",
    "CallsiteArgumentClass8616",
    "CallsiteMachineFrameKind8616",
    "CallsiteReturnUseKind8616",
    "CallsiteStackCleanupEvidence8616",
    "CallsiteSummary8616",
    "CallsiteTargetInventory8616",
    "StructuredCallKind8616",
    "bind_structured_callsite_identity_8616",
    "build_callsite_summary_inventory_8616",
    "caller_return_use_evidence_by_addr_8616",
    "caller_return_use_program_scope_8616",
    "callsite_machine_frame_kind_8616",
    "callsite_summary_inventory_8616",
    "callsite_target_name_for_project_8616",
    "collect_caller_return_use_evidence_8616",
    "known_helper_abi_widths_8616",
    "known_helper_is_variadic_8616",
    "logical_argument_widths_from_callsite_8616",
    "record_caller_return_use_evidence_8616",
    "structured_call_kind_8616",
    "structured_callsite_addr_8616",
    "structured_callsite_target_addr_8616",
    "summarize_x86_16_callsite",
]

log: logging.Logger = logging.getLogger(__name__)
_DynamicCallsiteValue8616 = typing.TypeAliasType("_DynamicCallsiteValue8616", Any)  # noqa: UP040 - Cython cannot parse PEP 695 type statements.
_CallsiteTuple8616 = typing.TypeAliasType("_CallsiteTuple8616", tuple[object, ...])  # noqa: UP040 - Cython cannot parse PEP 695 type statements.

@cython.locals(widths=object)
def known_helper_abi_widths_8616(symbol_name: str | None) -> tuple[int, ...] | None:
    """Return explicit logical ABI widths for a known runtime helper."""
    normalized = normalize_callee_name_8616(symbol_name)
    widths = known_helper_logical_argument_widths_8616(normalized)
    return None if widths is None else tuple(int(width) for width in iter(widths))


@cython.ccall
def known_helper_is_variadic_8616(symbol_name: str | None) -> cython.bint:
    """Return whether a known runtime helper has an open-ended argument list."""
    normalized = normalize_callee_name_8616(symbol_name)
    return bool(_catalog_helper_is_variadic_8616(normalized))


@cython.ccall
def _dynamic_callsite_getattr_8616(obj: object, name: str, default: object = None) -> Any:  # noqa: ANN401
    """Read an attribute across the dynamic third-party angr/Capstone callsite boundary."""
    return builtins.getattr(obj, name, default)


@cython.ccall
def _dynamic_callsite_setattr_8616(obj: object, name: str, value: object) -> None:
    """Write an attribute across the dynamic third-party angr/Capstone callsite boundary."""
    builtins.setattr(obj, name, value)


class _CapstoneInstructionSurface8616(Protocol):
    """Typed fields used from a third-party Capstone instruction."""

    address: cython.longlong
    id: cython.longlong
    size: cython.longlong
    mnemonic: str
    op_str: str
    operands: tuple[object, ...]

    def reg_name(self, reg_id: cython.longlong) -> str:
        """Return the backend register name for an operand register id."""
        ...

    def regs_access(self) -> tuple[list[int], list[int]]:
        """Return the registers read and written by this instruction."""
        ...


class _AngrInstructionWrapperSurface8616(Protocol):
    """Typed angr instruction wrapper carrying a Capstone instruction."""

    insn: _CapstoneInstructionSurface8616


class _AngrFunctionPrototypeSurface8616(Protocol):
    """Typed angr function fields used to rank recovered ABI prototypes."""

    prototype: object | None
    is_prototype_guessed: cython.bint


class _CapstoneOperandSurface8616(Protocol):
    """Typed fields used from a third-party Capstone operand."""

    type: cython.longlong
    reg: cython.longlong
    imm: cython.longlong
    size: cython.longlong
    mem: object


class _DirectedGraphSurface8616(Protocol):
    """Typed fields used from a third-party function CFG."""

    nodes: Iterable[object]

    def predecessors(self, node: object) -> Iterable[object]:
        """Return direct predecessor nodes for one CFG node."""
        ...


class CallsiteReturnShape8616(Enum):
    """AX-family return register width observed after a callsite."""

    AX = "ax"
    DX_AX = "dx_ax"


class StructuredCallKind8616(Enum):
    """Typed classification for machine calls versus codegen intrinsics."""

    MACHINE_CALL = "machine_call"
    CODEGEN_INSERT_INTRINSIC = "codegen_insert_intrinsic"


class CallsiteMachineFrameKind8616(StrEnum):
    """Typed machine return-frame category for a recovered callsite."""

    NEAR = "near"
    FAR = "far"

    @property
    def return_frame_width(self) -> cython.longlong:
        """Return the number of bytes pushed by the machine call itself."""
        return 2 if self is CallsiteMachineFrameKind8616.NEAR else 4


@cython.ccall
def structured_call_kind_8616(call: object) -> StructuredCallKind8616:
    """Classify a structured call without treating codegen intrinsics as calls."""
    candidate: object
    callee_target = _dynamic_callsite_getattr_8616(call, "callee_target", None)
    callee_func = _dynamic_callsite_getattr_8616(call, "callee_func", None)
    callee_name = _dynamic_callsite_getattr_8616(callee_func, "name", None)
    for candidate in (callee_target, callee_name):
        if isinstance(candidate, str) and candidate.rsplit(".", 1)[-1].lstrip("_") == "INSERT":
            return StructuredCallKind8616.CODEGEN_INSERT_INTRINSIC
    return StructuredCallKind8616.MACHINE_CALL


class _CallerReturnUseEvidenceOwner8616(Protocol):
    """Typed Inertia evidence field carried by a third-party project object."""

    _inertia_caller_return_use_evidence_by_addr_8616: dict[int, CallerReturnUseEvidence8616]


@cython.ccall
def caller_return_use_evidence_by_addr_8616(
    owner: object | None,
) -> dict[int, CallerReturnUseEvidence8616]:
    """Read the owned caller-use evidence contract from a project carrier."""
    if owner is None:
        return {}
    carrier = cast(_CallerReturnUseEvidenceOwner8616, owner)
    try:
        evidence_by_addr = carrier._inertia_caller_return_use_evidence_by_addr_8616
    except AttributeError:
        return {}
    if not isinstance(evidence_by_addr, dict):
        raise TypeError("caller return-use evidence carrier must be a dict")
    return evidence_by_addr


@cython.ccall
def record_caller_return_use_evidence_8616(
    owner: object,
    function_addr: cython.longlong,
    evidence: CallerReturnUseEvidence8616,
) -> None:
    """Record typed caller-use evidence on a project carrier."""
    evidence_by_addr = dict(caller_return_use_evidence_by_addr_8616(owner))
    evidence_by_addr[function_addr] = evidence
    cast(_CallerReturnUseEvidenceOwner8616, owner)._inertia_caller_return_use_evidence_by_addr_8616 = evidence_by_addr


class CallsitePushSourceKind8616(Enum):
    """Structured source categories for values pushed as call arguments."""

    BP_VALUE = "bp"
    BP_ADDRESS = "bp_addr"
    BP_INDEX_ADDRESS = "bp_index_addr"
    GLOBAL_VALUE = "global"
    GLOBAL_INDEX_VALUE = "global_index"
    SEGMENTED_INDIRECT_VALUE = "seg_indirect"
    IMMEDIATE = "imm"
    EXPR = "expr"
    RETURN_REGISTER = "ret_reg"
    REGISTER_VALUE = "reg"
    SEGMENT = "seg"


class CallsitePushExprOp8616(Enum):
    """Operations used to describe reconstructed push-argument expressions."""

    ADD = "add"
    ADC = "adc"
    SUB = "sub"
    SBB = "sbb"
    ADD_SOURCE = "add_source"
    ADC_SOURCE = "adc_source"
    SUB_SOURCE = "sub_source"
    SBB_SOURCE = "sbb_source"
    AND = "and"
    OR = "or"
    XOR = "xor"
    SHL = "shl"
    SHR = "shr"
    SAR = "sar"
    NEG = "neg"
    MUL = "mul"
    SIGN_EXT_HI = "sign_ext_hi"


class CallsiteArgumentClass8616(StrEnum):
    """Binary-seeded logical C argument classes."""

    VALUE = "value"
    POINTER = "pointer"


@dataclasses.dataclass(frozen=True, )
class CallsiteStackCleanupEvidence8616:
    """Exact caller-side stack cleanup instruction recovered after one call."""

    amount: cython.longlong
    instruction_addr: cython.longlong


@dataclasses.dataclass(frozen=True, )
class CallsiteSummary8616:
    """Structured 16-bit x86 callsite facts consumed by lowering/postprocess."""

    callsite_addr: cython.longlong
    target_addr: int | None
    return_addr: int | None
    kind: str | None
    arg_count: int | None
    arg_widths: tuple[int, ...]
    stack_cleanup: int | None
    return_register: str | None
    return_used: bool | None
    stack_probe_helper: cython.bint = False
    stack_probe_allocation_size: int | None = None
    helper_return_state: str = "none"
    helper_return_space: str | None = None
    helper_return_width: int | None = None
    helper_return_address_kind: str = "none"
    return_shape: str | None = None
    push_arg_sources: tuple[_CallsiteTuple8616 | None, ...] = field(default=(), compare=False)
    push_arg_instruction_addrs: tuple[int, ...] = field(default=(), compare=False)
    return_store_destination: tuple[str, int] | None = None
    return_store_width: int | None = None
    target_source: _CallsiteTuple8616 | None = None
    return_use_kind: CallsiteReturnUseKind8616 | None = None
    logical_arg_widths: tuple[int, ...] = field(default=(), compare=False)
    logical_arg_classes: tuple[CallsiteArgumentClass8616, ...] = field(default=(), compare=False)
    stack_cleanup_instruction_addr: int | None = None
    predecessor_stack_merge: CallsitePredecessorStackMerge8616 | None = field(default=None, compare=False)
    return_store_instruction_addr: int | None = None
    push_arg_address_break_evidence: tuple[PartialRegisterAddressBreakEvidence8616 | None, ...] = field(default=(), compare=False)

    def brief(self) -> str:
        """Return a compact diagnostic rendering of the callsite summary."""
        return (
            f"callsite={self.callsite_addr:#x} "
            f"target={None if self.target_addr is None else hex(self.target_addr)} "
            f"args={self.arg_count} "
            f"return_shape={self.return_shape} "
            f"probe_allocation={self.stack_probe_allocation_size} "
            f"helper_return={self.helper_return_state} "
            f"helper_space={self.helper_return_space} "
            f"helper_width={self.helper_return_width} "
            f"helper_addr_kind={self.helper_return_address_kind}"
        )

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-friendly representation of the summary contract."""
        return asdict(self)


@cython.ccall
def callsite_machine_frame_kind_8616(
    summary: CallsiteSummary8616,
) -> CallsiteMachineFrameKind8616 | None:
    """Normalize legacy call-kind spellings at the summary boundary."""
    if summary.kind is None:
        return None
    return {
        "near": CallsiteMachineFrameKind8616.NEAR,
        "direct_near": CallsiteMachineFrameKind8616.NEAR,
        "far": CallsiteMachineFrameKind8616.FAR,
        "direct_far": CallsiteMachineFrameKind8616.FAR,
    }.get(summary.kind)


class _StructuredCallsiteTagMap8616(Protocol):
    """Dictionary-like tags exposed by Python and Rust-backed AIL nodes."""

    def items(self) -> Iterable[tuple[str, object]]:
        """Return structured tag entries."""
        ...


class _StructuredCallsiteTagCarrier8616(Protocol):
    """Third-party structured-call tag field carrying exact recovery metadata."""

    tags: _StructuredCallsiteTagMap8616 | dict[str, object]


@cython.ccall
def _structured_callsite_tags_8616(
    call: _StructuredCallsiteTagCarrier8616,
) -> dict[str, object] | None:
    """Copy Python or Rust-backed AIL tags into an owned dictionary."""
    try:
        return dict(call.tags.items())
    except (AttributeError, TypeError, ValueError):
        return None


@cython.ccall
def structured_callsite_addr_8616(
    call: _StructuredCallsiteTagCarrier8616,
) -> int | None:
    """Return the exact machine callsite identity attached to a structured call."""
    callsite_addr: object
    tags: object
    tags = _structured_callsite_tags_8616(call)
    if tags is None:
        return None
    callsite_addr = tags.get("ins_addr")
    return callsite_addr if isinstance(callsite_addr, int) else None


@cython.ccall
def structured_callsite_target_addr_8616(
    call: _StructuredCallsiteTagCarrier8616,
) -> int | None:
    """Return the typed callee address persisted with one structured call."""
    tags: object
    target_addr: object
    tags = _structured_callsite_tags_8616(call)
    if tags is None:
        return None
    target_addr = tags.get("inertia_target_addr_8616")
    return target_addr if isinstance(target_addr, int) else None


@cython.ccall
def bind_structured_callsite_identity_8616(
    call: _StructuredCallsiteTagCarrier8616,
    summary: CallsiteSummary8616,
) -> None:
    """Persist a typed machine-call identity across AST cloning/regeneration.

    A conflicting instruction tag is evidence corruption and must stop the
    pipeline rather than silently rebinding a structured call.
    """
    existing_callsite_addr: object
    existing_target_addr: object
    tags: object
    tags = _structured_callsite_tags_8616(call)
    if tags is None:
        raise PipelineHardError("structured call has no writable tag mapping")
    existing_callsite_addr = tags.get("ins_addr")
    if isinstance(existing_callsite_addr, int) and operator.ne(existing_callsite_addr, summary.callsite_addr):
        raise PipelineHardError(
            "structured callsite identity conflicts with typed summary: "
            f"tag={existing_callsite_addr:#x} summary={summary.callsite_addr:#x}"
        )
    existing_target_addr = tags.get("inertia_target_addr_8616")
    if (
        isinstance(existing_target_addr, int)
        and isinstance(summary.target_addr, int)
        and operator.ne(existing_target_addr, summary.target_addr)
    ):
        raise PipelineHardError(
            "structured callee identity conflicts with typed summary: "
            f"tag={existing_target_addr:#x} summary={summary.target_addr:#x}"
        )
    target_tags = (
        {"inertia_target_addr_8616": summary.target_addr}
        if isinstance(summary.target_addr, int)
        else {}
    )
    call.tags = {**tags, "ins_addr": summary.callsite_addr, **target_tags}


@cython.ccall
def rebind_cloned_structured_callsite_identity_8616(
    call: _StructuredCallsiteTagCarrier8616,
    inherited_summary: CallsiteSummary8616,
    replacement_summary: CallsiteSummary8616,
) -> None:
    """Retag a proven clone while preserving ordinary identity conflicts.

    AST cloning intentionally copies the source call's instruction tag. Only
    the Structuring split for two exact calls to the same callee may replace
    that inherited identity. The clone must still carry the source summary's
    exact tag and both summaries must identify the same callee.
    """
    inherited_callsite_addr: object
    tags: object
    if operator.ne(inherited_summary.target_addr, replacement_summary.target_addr):
        raise PipelineHardError(
            "cloned structured callsite cannot change typed callee identity: "
            f"source={inherited_summary.target_addr!r} "
            f"replacement={replacement_summary.target_addr!r}"
        )
    tags = _structured_callsite_tags_8616(call)
    if tags is None:
        raise PipelineHardError("cloned structured call has no writable tag mapping")
    inherited_callsite_addr = tags.get("ins_addr")
    if operator.ne(inherited_callsite_addr, inherited_summary.callsite_addr):
        raise PipelineHardError(
            "cloned structured callsite does not carry its proven source identity: "
            f"tag={inherited_callsite_addr!r} "
            f"source={inherited_summary.callsite_addr:#x}"
        )
    target_tags = (
        {"inertia_target_addr_8616": replacement_summary.target_addr}
        if isinstance(replacement_summary.target_addr, int)
        else {}
    )
    call.tags = {
        **tags,
        "ins_addr": replacement_summary.callsite_addr,
        **target_tags,
    }


class _CallsiteSummaryInventoryOwner8616(Protocol):
    """Typed Inertia callsite inventory carried by an angr codegen object."""

    _inertia_callsite_summary_inventory_8616: dict[int, CallsiteSummary8616]


@cython.ccall
def callsite_summary_inventory_8616(owner: object | None) -> dict[int, CallsiteSummary8616]:
    """Return the authoritative owned callsite inventory or fail its contract."""
    callsite_addr: object
    summary: object
    if owner is None:
        return {}
    carrier = cast(_CallsiteSummaryInventoryOwner8616, owner)
    try:
        inventory = carrier._inertia_callsite_summary_inventory_8616
    except AttributeError:
        return {}
    if not isinstance(inventory, dict):
        raise TypeError("callsite summary inventory carrier must be a dict")
    for callsite_addr, summary in inventory.items():
        if not isinstance(callsite_addr, int):
            raise TypeError("callsite summary inventory keys must be integers")
        if not isinstance(summary, CallsiteSummary8616):
            raise TypeError("callsite summary inventory values must be CallsiteSummary8616")
        if operator.ne(summary.callsite_addr, callsite_addr):
            raise ValueError("callsite summary inventory key must match summary.callsite_addr")
    return inventory


@cython.ccall
def build_callsite_summary_inventory_8616(
    function: object,
    callsite_addrs: Iterable[cython.longlong],
) -> dict[int, CallsiteSummary8616]:
    """Build the authoritative typed summary inventory for exact callsites."""
    summary: object
    callsite_addr: object
    typed_function = cast(SimpleNamespace, function)
    callsite_addrs = tuple(sorted(set(callsite_addrs)))
    target_inventory = CallsiteTargetInventory8616.collect(function, callsite_addrs)
    inventory: dict[cython.longlong, CallsiteSummary8616] = {}
    for callsite_addr in callsite_addrs:
        if not isinstance(callsite_addr, int):
            raise TypeError("callsite summary inventory addresses must be integers")
        summary = summarize_x86_16_callsite(
            typed_function,
            callsite_addr,
            target_inventory=target_inventory,
        )
        if summary is not None:
            inventory[callsite_addr] = summary
    return inventory


def logical_argument_widths_from_callsite_8616(
    summary: CallsiteSummary8616 | None,
    *,
    expected_arg_count: int | None,
) -> tuple[int, ...] | None:
    """Return logical argument widths when each argument has one proven push.

    Callsite widths and sources are stored in execution push order. The result
    is returned in source argument order. Multi-push values such as real-mode
    far pointers intentionally refuse this projection; their logical width must
    come from explicit ABI evidence.
    """
    if summary is None or not isinstance(expected_arg_count, int) or expected_arg_count <= 0:
        return None
    widths = summary.arg_widths
    sources = summary.push_arg_sources
    if operator.ne(len(widths), expected_arg_count) or operator.ne(len(sources), expected_arg_count):
        return None
    if any(not isinstance(width, int) or width <= 0 for width in iter(widths)):
        return None
    if any(source is None for source in iter(sources)):
        return None
    return tuple(reversed(widths))


def _logical_arg_interface_for_target_8616(
    function: object,
    target_addr: int | None,
) -> tuple[tuple[cython.longlong, ...], tuple[CallsiteArgumentClass8616, ...]]:
    """Return prototype-backed widths without guessing pointer/value classes.

    An angr scalar prototype may be synthesized from physical stack width
    alone. Conversely, a pointer prototype can be introduced by later
    materialization. Neither origin, by itself, is independent binary proof of
    the logical argument class. Class evidence is therefore populated only by
    owning reconciliation paths such as exact far-pointer grouping.
    """
    candidate: object
    candidate_addr: object
    candidate_project: object
    if not isinstance(target_addr, int):
        return (), ()
    try:
        project = cast(Any, function).project
    except AttributeError:
        return (), ()
    candidates: list[tuple[cython.bint, cython.longlong, tuple[cython.longlong, ...]]] = []
    candidate_order = 0
    for candidate_project in _prototype_candidate_projects_8616(project):
        for candidate_addr in dict.fromkeys(
            addr for addr in builtins.iter(_prototype_candidate_addrs_8616(project, target_addr))
            if addr >= 0
        ):
            candidate_order += 1
            candidate = _prototype_widths_for_addr_8616(
                candidate_project, candidate_addr, candidate_order
            )
            if candidate is not None:
                candidates.append(candidate)
    if candidates:
        _is_guessed, _order, selected_widths = min(
            candidates,
            key=lambda candidate: (candidate[0], candidate[1]),
        )
        return selected_widths, ()
    return (), ()


@cython.ccall
def _prototype_candidate_addrs_8616(project: object, target_addr: cython.longlong) -> list[int]:
    """Return the target plus any original-delta rebased addresses."""
    candidate_addrs: list[cython.longlong] = [target_addr]
    original_delta = _dynamic_callsite_getattr_8616(
        project, "_inertia_original_linear_delta", None
    )
    if isinstance(original_delta, int):
        candidate_addrs.extend((target_addr + original_delta, target_addr - original_delta))
    return candidate_addrs


@cython.ccall
def _prototype_candidate_projects_8616(project: object) -> list[object]:
    """Return the active project plus the pre-rebase project when present."""
    original_project: object
    candidate_projects: list[object] = [project]
    original_project = _dynamic_callsite_getattr_8616(
        project, "_inertia_original_project", None
    )
    if original_project is not None:
        candidate_projects.append(original_project)
    return candidate_projects


@cython.ccall
def _prototype_widths_for_addr_8616(
    candidate_project: object,
    candidate_addr: cython.longlong,
    candidate_order: cython.longlong,
) -> tuple[bool, int, tuple[int, ...]] | None:
    """Return (is_guessed, order, widths) for one candidate callee prototype."""
    callee: object
    try:
        callee = cast(Any, candidate_project).kb.functions.function(addr=candidate_addr, create=False)
    except (AttributeError, KeyError):
        return None
    if callee is None:
        return None
    typed_callee = cast(_AngrFunctionPrototypeSurface8616, callee)
    try:
        prototype = typed_callee.prototype
    except AttributeError:
        return None
    if not isinstance(prototype, SimTypeFunction):
        return None
    widths = _prototype_arg_widths_8616(prototype)
    if not widths:
        return None
    try:
        is_guessed = bool(typed_callee.is_prototype_guessed)
    except AttributeError:
        is_guessed = True
    return is_guessed, candidate_order, widths


@cython.ccall
@cython.locals(arg_type=object)
def _prototype_arg_widths_8616(prototype: SimTypeFunction) -> tuple[cython.longlong, ...]:
    """Convert prototype argument bit sizes into at least 2-byte widths."""
    widths: list[cython.longlong] = []
    for arg_type in tuple(prototype.args or ()):
        if isinstance(arg_type, SimTypeBottom):
            return ()
        try:
            size_bits = arg_type.size
        except AttributeError:
            return ()
        if not isinstance(size_bits, int):
            return ()
        widths.append(max(2, (size_bits + 7) // 8))
    return tuple(widths)


@cython.ccall
def _logical_arg_widths_for_target_8616(function: object, target_addr: int | None) -> tuple[int, ...]:
    """Return logical ABI widths from a binary-seeded target prototype."""
    widths, _classes = _logical_arg_interface_for_target_8616(function, target_addr)
    return widths


@cython.ccall
def _is_stack_probe_target_name_8616(name: str | None) -> cython.bint:
    return bool(is_x86_16_stack_probe_name_8616(name))


@cython.ccall
def _evidence_name_8616(evidence: object) -> str | None:
    """Read a typed helper-evidence name from the dynamic compiler-helper boundary."""
    name = _dynamic_callsite_getattr_8616(evidence, "name", None)
    return name if isinstance(name, str) else None


@cython.ccall
@cython.locals(label=object, labels=object)
def _lookup_label_at_addr_8616(
    candidate_project: object, candidate_addr: cython.longlong, evidence: object
) -> str | None:
    """Return a label-backed target name for one project/address, or None."""
    for labels in (
        _dynamic_callsite_getattr_8616(_dynamic_callsite_getattr_8616(candidate_project, "kb", None), "labels", None),
        _dynamic_callsite_getattr_8616(_dynamic_callsite_getattr_8616(candidate_project, "_inertia_lst_metadata", None), "code_labels", None),
    ):
        if labels is None:
            continue
        try:
            label = labels.get(candidate_addr)
        except Exception as ex:
            log.debug(
                "callsite label lookup failed project=%r addr=%#x: %s",
                candidate_project,
                candidate_addr,
                ex,
            )
            label = None
        if isinstance(label, str) and label:
            if evidence is not None:
                normalized = normalize_callee_name_8616(label)
                if (
                    not isinstance(normalized, str) or normalized.startswith(("sub_", "loc_"))
                ):
                    return _evidence_name_8616(evidence)
            return label
    return None


@cython.ccall
def _lookup_name_at_addr_8616(
    candidate_project: object, lookup: object, candidate_addr: cython.longlong
) -> str | None:
    """Resolve a target name for one project/address, or None to keep looking."""
    evidence: object
    generic_name: str | None
    label: object
    evidence = identify_x86_16_compiler_helper_at_8616(candidate_project, candidate_addr)
    generic_name = None
    if callable(lookup):
        try:
            callee = lookup(addr=candidate_addr, create=False)
        except Exception as ex:
            log.debug(
                "callsite target lookup failed project=%r addr=%#x: %s",
                candidate_project,
                candidate_addr,
                ex,
            )
            callee = None
        name = _dynamic_callsite_getattr_8616(callee, "name", None)
        if isinstance(name, str) and name:
            normalized = normalize_callee_name_8616(name)
            if evidence is not None and (
                not isinstance(normalized, str) or normalized.startswith(("sub_", "loc_"))
            ):
                return _evidence_name_8616(evidence)
            if _is_stack_probe_target_name_8616(name):
                return name
            generic_name = name
    label = _lookup_label_at_addr_8616(candidate_project, candidate_addr, evidence)
    if label is not None:
        return label
    if evidence is not None:
        return _evidence_name_8616(evidence)
    if generic_name is not None:
        return generic_name
    return None


@cython.ccall
def _lookup_target_name_8616(function: object, target_addr: int | None) -> str | None:
    name: object
    addr: object
    candidate_addr: object
    candidate_project: object
    if not isinstance(target_addr, int):
        return None
    project = _dynamic_callsite_getattr_8616(function, "project", None)
    original_delta = _dynamic_callsite_getattr_8616(project, "_inertia_original_linear_delta", None)
    lookup_addrs = [target_addr]
    if isinstance(original_delta, int):
        lookup_addrs.append(target_addr + original_delta)
        rebased = target_addr - original_delta
        if rebased >= 0:
            lookup_addrs.append(rebased)
    deduped_addrs: list[cython.longlong] = []
    for addr in lookup_addrs:
        if addr not in deduped_addrs:
            deduped_addrs.append(addr)

    for candidate_project in (project, _dynamic_callsite_getattr_8616(project, "_inertia_original_project", None)):
        kb_functions = _dynamic_callsite_getattr_8616(_dynamic_callsite_getattr_8616(candidate_project, "kb", None), "functions", None)
        lookup = _dynamic_callsite_getattr_8616(kb_functions, "function", None)
        for candidate_addr in deduped_addrs:
            name = _lookup_name_at_addr_8616(candidate_project, lookup, candidate_addr)
            if name is not None:
                return name
    return None


@cython.ccall
def callsite_target_name_for_project_8616(project: object, target_addr: int | None) -> str | None:
    """Resolve a call target name from the project metadata and address evidence."""
    return _lookup_target_name_8616(SimpleNamespace(project=project), target_addr)


@cython.ccall
def _mnemonic(insn: object) -> str:
    """Return a normalized mnemonic from the typed Capstone boundary."""

    try:
        mnemonic = cast(_CapstoneInstructionSurface8616, insn).mnemonic
    except AttributeError:
        return ""
    return str(mnemonic or "").strip().lower()


@cython.ccall
def _capstone_insn(insn: object) -> _CapstoneInstructionSurface8616:
    """Return a typed Capstone instruction from an optional angr wrapper."""

    try:
        return cast(_AngrInstructionWrapperSurface8616, insn).insn
    except AttributeError:
        return cast(_CapstoneInstructionSurface8616, insn)


@cython.ccall
def _operand_reg_name(insn: object, operand: object) -> str | None:
    memory: object
    operand_type: object
    surface = cast(_CapstoneOperandSurface8616, operand)
    try:
        operand_type = surface.type
    except AttributeError:
        operand_type = None
    if operand_type is not None and operator.ne(operand_type, X86_OP_REG):
        return None
    if operand_type is None:
        try:
            memory = surface.mem
        except AttributeError:
            memory = None
        if memory is not None:
            return None
    try:
        reg = surface.reg
    except AttributeError:
        return None
    if not isinstance(reg, int):
        return None
    capstone_insn = _capstone_insn(insn)
    try:
        value = capstone_insn.reg_name(reg)
    except (AttributeError, Exception) as ex:
        log.debug("capstone reg_name lookup failed reg=%r: %s", reg, ex)
        value = None
    if isinstance(value, str) and value:
        return value.lower()
    return None


@cython.ccall
def _operand_imm_value(operand: object) -> int | None:
    surface = cast(_CapstoneOperandSurface8616, operand)
    try:
        operand_type = surface.type
    except AttributeError:
        operand_type = None
    if isinstance(operand_type, int) and operand_type != X86_OP_IMM:
        return None
    try:
        imm = surface.imm
    except AttributeError:
        return None
    return imm if isinstance(imm, int) else None


@cython.ccall
def _operand_mem_value_8616(operand: object) -> _DynamicCallsiteValue8616:
    """Return memory metadata from the typed Capstone operand boundary."""

    surface = cast(_CapstoneOperandSurface8616, operand)
    try:
        operand_type = surface.type
    except AttributeError:
        return None
    if operand_type != X86_OP_MEM:
        return None
    try:
        return surface.mem
    except AttributeError:
        return None


@cython.ccall
def _operand_is_reg(insn: object, operand: object, names: Collection[str]) -> cython.bint:
    reg_name: object
    reg_name = _operand_reg_name(insn, operand)
    return reg_name in names if reg_name is not None else False


@cython.ccall
def _instruction_operands(insn: object) -> tuple[object, ...]:
    """Return operands from the typed Capstone instruction boundary."""

    try:
        return tuple(_capstone_insn(insn).operands or ())
    except AttributeError:
        return ()


@cython.ccall
def _fixed_stack_probe_allocation_before_call_8616(
    insns: tuple[object, ...],
    call_index: cython.longlong,
) -> int | None:
    """Return a bounded immediate AX allocation immediately preceding a probe."""
    for index in range(call_index - 1, max(-1, call_index - 5), -1):
        insn = insns[index]
        operands = _instruction_operands(insn)
        if _mnemonic(insn) == "mov" and len(operands) == 2:
            if not _operand_is_reg(insn, operands[0], {"ax"}):
                continue
            value = _operand_imm_value(operands[1])
            return value if isinstance(value, int) and 0 <= value <= 0x7FFF else None
        mnemonic = _mnemonic(insn)
        if mnemonic.startswith(("j", "ret")) or is_x86_16_call_mnemonic_8616(mnemonic):
            return None
    return None


@cython.ccall
def _instruction_address_8616(insn: object) -> int | None:
    """Return the typed Capstone instruction address when available."""

    try:
        address = cast(_CapstoneInstructionSurface8616, insn).address
    except AttributeError:
        return None
    return address if isinstance(address, int) else None


@cython.ccall
def _instruction_size_8616(insn: object) -> int | None:
    """Return the typed Capstone instruction size when available."""

    try:
        size = cast(_CapstoneInstructionSurface8616, insn).size
    except AttributeError:
        return None
    return size if isinstance(size, int) else None


@cython.ccall
def _instruction_op_str_8616(insn: object) -> str:
    """Return the typed Capstone instruction operand rendering."""

    try:
        op_str = cast(_CapstoneInstructionSurface8616, insn).op_str
    except AttributeError:
        return ""
    return str(op_str or "")


@cython.ccall
def _find_call_index(insns: tuple[object, ...], callsite_addr: cython.longlong) -> int | None:
    idx: object
    insn: object
    for idx, insn in enumerate(insns):
        insn_addr = _instruction_address_8616(insn)
        if insn_addr == callsite_addr and is_x86_16_call_mnemonic_8616(_mnemonic(insn)):
            return idx
        insn_size = _instruction_size_8616(insn)
        if (
            isinstance(insn_addr, int)
            and isinstance(insn_size, int)
            and insn_size > 0
            and insn_addr < callsite_addr < insn_addr + insn_size
            and is_x86_16_call_mnemonic_8616(_mnemonic(insn))
        ):
            return idx
    return None


def _callsite_debug_insns_8616(
    debug: cython.bint, callsite_addr: cython.longlong, label: str, insns: tuple[object, ...]
) -> None:
    """Emit the callsite-window debug line when the env flag is enabled."""
    if not debug:
        return
    rendered = ", ".join(
        f"{_instruction_address_8616(insn):#x}:{_mnemonic(insn)} {_instruction_op_str_8616(insn)}"
        for insn in iter(insns[:12])
    )
    log.warning("[callsite-window] callsite=%#x %s count=%d %s", callsite_addr, label, len(insns), rendered)


@cython.ccall
@cython.locals(block=object, capstone_engine=object, memory=object)
def _decode_linear_window_8616(
    project: object, callsite_addr: cython.longlong, start_addr: cython.longlong, debug: cython.bint
) -> tuple[object, ...]:
    """Decode a linear instruction window ending after the callsite."""
    if not isinstance(start_addr, int) or start_addr > callsite_addr:
        return ()
    size = max(callsite_addr - start_addr + 16, 16)
    try:
        block = cast(Any, project).factory.block(
            start_addr,
            size=size,
            num_inst=max(callsite_addr - start_addr + 8, 8),
            strict_block_end=False,
            opt_level=0,
        )
    except Exception as ex:
        log.debug(
            "callsite linear-window decode failed start=%#x callsite=%#x: %s", start_addr, callsite_addr, ex
        )
        block = None
    insns = tuple(_dynamic_callsite_getattr_8616(_dynamic_callsite_getattr_8616(block, "capstone", None), "insns", ()) or ()) if block is not None else ()
    _callsite_debug_insns_8616(debug, callsite_addr, f"factory-window start={start_addr:#x}", insns)
    if _find_call_index(insns, callsite_addr) is not None:
        return insns
    capstone_engine = _dynamic_callsite_getattr_8616(_dynamic_callsite_getattr_8616(project, "arch", None), "capstone", None)
    memory = _dynamic_callsite_getattr_8616(_dynamic_callsite_getattr_8616(project, "loader", None), "memory", None)
    if capstone_engine is None or memory is None:
        return insns
    try:
        data = bytes(memory.load(start_addr, size))
        capstone_insns = tuple(capstone_engine.disasm(data, start_addr))
        _callsite_debug_insns_8616(debug, callsite_addr, f"capstone-window start={start_addr:#x}", capstone_insns)
        return capstone_insns
    except Exception as ex:
        log.debug(
            "callsite capstone-window decode failed start=%#x callsite=%#x: %s", start_addr, callsite_addr, ex
        )
        return insns


@cython.ccall
def _block_insns_for_callsite(function: object, callsite_addr: cython.longlong) -> tuple[object, ...]:
    call_idx: object
    project: object
    window: object
    block_addr: object
    project = _dynamic_callsite_getattr_8616(function, "project", None)
    if project is None:
        return ()

    debug = bool(os.environ.get("INERTIA_DEBUG_CALLSITE_SUMMARY"))
    candidate_addrs = _callsite_candidate_block_addrs_8616(function, callsite_addr)

    for block_addr in reversed(candidate_addrs):
        try:
            insns = tuple(
                decoded_block_instructions_8616(project, block_addr, opt_level=0)
            )
        except Exception as ex:
            log.debug("callsite block decode failed block=%#x: %s", block_addr, ex)
            continue
        _callsite_debug_insns_8616(debug, callsite_addr, f"factory-block start={block_addr:#x}", insns)
        call_idx = _find_call_index(insns, callsite_addr)
        if call_idx is not None and call_idx > 0:
            return insns
        if call_idx is not None:
            window = _linear_window_for_callsite_8616(
                project, candidate_addrs, callsite_addr, debug
            )
            return window if window is not None else insns
    return ()


@cython.ccall
@cython.locals(block_addr=object)
def _callsite_candidate_block_addrs_8616(function: object, callsite_addr: cython.longlong) -> list[int]:
    """Return block-start candidates at or before the callsite, ascending."""
    candidate_addrs = [callsite_addr]
    func_addr = _dynamic_callsite_getattr_8616(function, "addr", None)
    if isinstance(func_addr, int) and func_addr <= callsite_addr:
        candidate_addrs.append(func_addr)
    for block_addr in tuple(sorted(_dynamic_callsite_getattr_8616(function, "block_addrs_set", ()) or ())):
        if block_addr == callsite_addr:
            continue
        if block_addr > callsite_addr:
            break
        candidate_addrs.append(block_addr)
    return candidate_addrs


@cython.ccall
def _linear_window_for_callsite_8616(
    project: object,
    candidate_addrs: list[int],
    callsite_addr: cython.longlong,
    debug: cython.bint,
) -> tuple[object, ...] | None:
    """Return the first linear window containing a preceded callsite."""
    window_idx: object
    start_addr: object
    for start_addr in reversed(candidate_addrs):
        window_insns = _decode_linear_window_8616(project, callsite_addr, start_addr, debug)
        window_idx = _find_call_index(window_insns, callsite_addr)
        if window_idx is not None and window_idx > 0:
            return window_insns
    return None


def _next_linear_block_insns(function: object, callsite_addr: cython.longlong) -> tuple[object, ...]:
    project: object
    block_addr: object
    project = _dynamic_callsite_getattr_8616(function, "project", None)
    if project is None:
        return ()
    candidate_addrs = sorted(addr for addr in iter(_dynamic_callsite_getattr_8616(function, "block_addrs_set", ()) or ()) if addr > callsite_addr)
    for block_addr in candidate_addrs:
        try:
            insns = tuple(
                decoded_block_instructions_8616(project, block_addr, opt_level=0)
            )
        except Exception as ex:
            log.debug("callsite next block decode failed block=%#x: %s", block_addr, ex)
            continue
        if insns:
            return insns
    return ()


@cython.ccall
def _call_return_addr_from_insn_8616(insn: object) -> int | None:
    """Return the linear fall-through address after a call instruction.

    Dynamic boundary: third-party Capstone instruction wrappers expose address and size.
    """

    insn_addr = _instruction_address_8616(insn)
    insn_size = _instruction_size_8616(insn)
    if isinstance(insn_addr, int) and isinstance(insn_size, int) and insn_size > 0:
        return insn_addr + insn_size
    return None


@cython.locals(project=object)
def _decode_linear_insns_at_8616(function: object, addr: cython.longlong, *, limit: cython.longlong) -> tuple[object, ...]:
    """Decode a bounded instruction window starting at a linear address.

    Dynamic boundary: angr project/block objects expose Capstone instruction wrappers.
    """

    project = _dynamic_callsite_getattr_8616(function, "project", None)
    if project is None or not isinstance(addr, int) or limit <= 0:
        return ()
    try:
        block = project.factory.block(
            addr,
            size=max(limit * 8, 16),
            num_inst=limit,
            strict_block_end=False,
            opt_level=0,
        )
    except TypeError:
        try:
            block = project.factory.block(addr, opt_level=0)
        except Exception as ex:
            log.debug("callsite follow decode failed addr=%#x: %s", addr, ex)
            return ()
    except Exception as ex:
        log.debug("callsite follow decode failed addr=%#x: %s", addr, ex)
        return ()
    try:
        capstone_block = _dynamic_callsite_getattr_8616(block, "capstone", None)
        insns = tuple(_dynamic_callsite_getattr_8616(capstone_block, "insns", ()) or ())
    except Exception as ex:
        log.debug("callsite follow decode bytes unavailable addr=%#x: %s", addr, ex)
        return ()
    if os.environ.get("INERTIA_DEBUG_CALLSITE_SUMMARY"):
        rendered = ", ".join(
            f"{_instruction_address_8616(insn):#x}:{_mnemonic(insn)} {_instruction_op_str_8616(insn)}"
            for insn in iter(insns[:limit])
        )
        log.warning("[callsite-follow] addr=%#x count=%d %s", addr, len(insns), rendered)
    return insns[:limit]


def _follow_insns_after_call_8616(
    function: object,
    insns: tuple[object, ...],
    idx: cython.longlong,
    callsite_addr: cython.longlong,
    *,
    limit: cython.longlong,
) -> list[object]:
    """Collect the bounded instruction window that immediately follows a call.

    Dynamic boundary: third-party Capstone instruction wrappers expose addresses.
    """

    follow_insns = list(insns[idx + 1 : idx + 1 + limit])
    if len(follow_insns) >= limit:
        return follow_insns
    call_insn = insns[idx] if 0 <= idx < len(insns) else None
    return_addr = _call_return_addr_from_insn_8616(call_insn)
    decoded: tuple[object, ...] = ()
    if isinstance(return_addr, int):
        decoded = _decode_linear_insns_at_8616(function, return_addr, limit=limit - len(follow_insns))
        existing_addrs = {_instruction_address_8616(insn) for insn in iter(follow_insns)}
        follow_insns.extend(insn for insn in iter(decoded) if _instruction_address_8616(insn) not in existing_addrs)
    if len(follow_insns) < limit:
        existing_addrs = {_instruction_address_8616(insn) for insn in iter(follow_insns)}
        follow_insns.extend(
            insn
            for insn in builtins.iter(_next_linear_block_insns(function, callsite_addr))
            if _instruction_address_8616(insn) not in existing_addrs
        )
    return follow_insns[:limit]


@cython.ccall
def _push_arg_width(insn: object) -> cython.longlong:
    operands = _instruction_operands(insn)
    if operands:
        try:
            size = cast(_CapstoneOperandSurface8616, operands[0]).size
        except AttributeError:
            size = None
        if isinstance(size, int) and size > 0:
            return size
    return 2


@cython.ccall
def _direct_call_target_for_insn_8616(function: object, insn: object) -> int | None:
    project: object
    project = _dynamic_callsite_getattr_8616(function, "project", None)
    callsite_addr = _instruction_address_8616(insn)
    if project is None or not isinstance(callsite_addr, int):
        return None
    try:
        target = resolve_direct_call_target_from_block(project, callsite_addr)
        return target if isinstance(target, int) else None
    except Exception:
        return None


def _callee_location_candidates_8616(
    function: object,
    target: cython.longlong,
) -> tuple[tuple[CallsiteCleanupProjectRole8616, object, cython.longlong], ...]:
    """Return deduplicated current/original locations for one direct callee."""
    project: object
    project = _dynamic_callsite_getattr_8616(function, "project", None)
    if project is None:
        return ()
    original_delta = _dynamic_callsite_getattr_8616(project, "_inertia_original_linear_delta", None)
    candidate_addrs = [target]
    if isinstance(original_delta, int):
        candidate_addrs.append(target + original_delta)
        if target >= original_delta:
            candidate_addrs.append(target - original_delta)
    deduped_addrs = tuple(dict.fromkeys(addr for addr in iter(candidate_addrs) if addr >= 0))
    candidate_projects = (
        (CallsiteCleanupProjectRole8616.CURRENT, project),
        (
            CallsiteCleanupProjectRole8616.ORIGINAL,
            _dynamic_callsite_getattr_8616(project, "_inertia_original_project", None),
        ),
    )
    return tuple(
        (project_role, candidate_project, candidate_addr)
        for project_role, candidate_project in iter(candidate_projects)
        if candidate_project is not None
        for candidate_addr in iter(deduped_addrs)
    )


@cython.ccall
def _callee_stack_cleanup_bytes_8616(
    function: object,
    insn: object,
    *,
    request_cache: CallsiteSummaryRequestCache8616 | None = None,
) -> int | None:
    """Return consistent callee cleanup from complete terminal evidence."""
    evidence: object
    evidence = _callee_terminal_stack_evidence_8616(
        function,
        insn,
        request_cache=request_cache,
    )
    if evidence is None:
        return None
    cleanup = evidence.consistent_cleanup
    return cleanup if isinstance(cleanup, int) else None


def _callee_terminal_stack_evidence_8616(
    function: object,
    insn: object,
    *,
    request_cache: CallsiteSummaryRequestCache8616 | None = None,
) -> TerminalStackCleanupEvidence8616 | None:
    """Return complete terminal stack and return-frame evidence for one call."""
    candidate_addr: object
    candidate_project: object
    project_role: object
    target = _direct_call_target_for_insn_8616(function, insn)
    if not isinstance(target, int):
        return None
    for project_role, candidate_project, candidate_addr in _callee_location_candidates_8616(
        function,
        target,
    ):
        def collect_candidate_cleanup(
            cleanup_project: object = candidate_project,
            cleanup_address: cython.longlong = candidate_addr,
        ) -> TerminalStackCleanupEvidence8616:
            """Collect one exact project-role/address cleanup result."""
            return terminal_stack_cleanup_at_address_8616(
                cleanup_project,
                cleanup_address,
            )

        evidence = (
            collect_candidate_cleanup()
            if request_cache is None
            else request_cache.terminal_cleanup(
                project_role,
                candidate_addr,
                collect_candidate_cleanup,
            )
        )
        if evidence.complete:
            return evidence
    return None


@cython.ccall
def _is_segment_register_push_8616(insn: object) -> cython.bint:
    if not _mnemonic(insn).startswith("push"):
        return False
    operands = _instruction_operands(insn)
    return len(operands) == 1 and _operand_reg_name(insn, operands[0]) in {"cs", "ds", "es", "ss"}


@cython.ccall
def _dest_reg_not_frame_8616(insn: object, operands: tuple[object, ...]) -> cython.bint:
    """Return whether the destination operand is a non-frame register."""
    dest_name: object
    dest_name = _operand_reg_name(insn, operands[0])
    return dest_name not in {"sp", "bp", "ss", "ds", "es", "cs"} if dest_name is not None else False


@cython.ccall
def _destination_reg_8616(insn: object, operands: tuple[object, ...]) -> str | None:
    """Return the register an instruction writes, or ``None`` for any other destination."""
    if not operands:
        return None
    return _operand_reg_name(insn, operands[0])


@cython.ccall
def _writes_byte_half_8616(insn: object, operands: tuple[object, ...], reg_name: str) -> cython.bint:
    """Return whether an instruction rewrites one byte half of a word register."""
    destination: str | None
    parents = {
        "al": "ax", "ah": "ax", "bl": "bx", "bh": "bx",
        "cl": "cx", "ch": "cx", "dl": "dx", "dh": "dx",
    }
    destination = _destination_reg_8616(insn, operands)
    return isinstance(destination, str) and operator.eq(parents.get(destination), reg_name)


@cython.ccall
def _transparent_between_push_args_8616(insn: object) -> cython.bint:
    """Allow register calculations between pushes without crossing frame writes."""
    expected: object
    mnemonic = _mnemonic(insn)
    if mnemonic in {"cbw", "cwd", "cwde", "cdq", "nop"}:
        return True
    operands = _instruction_operands(insn)
    if mnemonic in {"mul", "imul"}:
        if len(operands) == 1:
            return True
        return len(operands) in {2, 3} and _dest_reg_not_frame_8616(insn, operands)
    expected_operands = {
        "inc": 1, "dec": 1, "neg": 1, "not": 1,
        "mov": 2, "lea": 2,
        "adc": 2, "add": 2, "sbb": 2, "sub": 2,
        "sar": 2, "shl": 2, "shr": 2,
        "and": 2, "or": 2, "xor": 2,
    }
    expected = expected_operands.get(mnemonic)
    return expected is not None and operator.eq(len(operands), expected) and _dest_reg_not_frame_8616(insn, operands)


@cython.ccall
def _nested_argument_rewind_barrier_8616(insn: object) -> cython.bint:
    """Recognize instructions whose stack barrier can have an exact rewind."""
    mnemonic = _mnemonic(insn)
    return mnemonic in {"add", "pop"} or is_x86_16_call_mnemonic_8616(mnemonic)


def _word_replacement_call_window_8616(
    function: object, insns: tuple[object, ...], pop_idx: cython.longlong, sink_idx: cython.longlong,
) -> tuple[int, int] | None:
    """Find the exact call and one input word retired at the replacement POP."""
    if pop_idx == 0:
        return None
    source_addr = _instruction_address_8616(insns[0])
    sink_addr = _instruction_address_8616(insns[sink_idx])
    if source_addr is None or sink_addr is None:
        return None
    if not _unique_cfg_predecessor_chain_8616(function, source_addr, sink_addr):
        return None
    call_idx = pop_idx - 1
    if _proven_word_replacement_after_call_8616(function, insns[call_idx], insns[pop_idx:pop_idx + 2]):
        return call_idx, 2
    return None


def _nested_call_argument_window_8616(
    function: object, insns: tuple[object, ...], call_idx: cython.longlong, sink_idx: cython.longlong,
) -> tuple[int, int] | None:
    """Prove which call and byte count an argument-scan barrier consumes."""
    call_addr: object
    caller_cleanup: int | None
    cleanup: object
    helper_widths: object
    if _mnemonic(insns[call_idx]) == "pop":
        return _word_replacement_call_window_8616(function, insns, call_idx, sink_idx)
    caller_cleanup = None
    if _mnemonic(insns[call_idx]) == "add":
        if call_idx == 0 or not is_x86_16_call_mnemonic_8616(_mnemonic(insns[call_idx - 1])):
            return None
        call_idx -= 1
        call_addr = _instruction_address_8616(insns[call_idx])
        if call_addr is None or _callee_stack_cleanup_bytes_8616(function, insns[call_idx]) != 0:
            return None
        cleanup = _stack_cleanup_after_call(function, insns, call_idx, call_addr)
        if cleanup is None:
            return None
        caller_cleanup = cleanup.amount
    argument_bytes = caller_cleanup if caller_cleanup is not None else _callee_stack_cleanup_bytes_8616(function, insns[call_idx])
    if not isinstance(argument_bytes, int) or argument_bytes <= 0:
        target_addr = _direct_call_target_for_insn_8616(function, insns[call_idx])
        helper_widths = known_helper_abi_widths_8616(_lookup_target_name_8616(function, target_addr))
        argument_bytes = sum(helper_widths) if helper_widths is not None else None
    if not isinstance(argument_bytes, int) or argument_bytes <= 0:
        if os.environ.get("INERTIA_DEBUG_CALLSITE_SUMMARY"):
            log.warning(
                "[callsite-window] nested-call rewind refused callsite=%#x argument_bytes=%r",
                _instruction_address_8616(insns[call_idx]) or -1,
                argument_bytes,
            )
        return None
    return call_idx, argument_bytes


@cython.ccall
def _rewind_nested_call_args_8616(
    function: object, insns: tuple[object, ...], call_idx: cython.longlong, sink_idx: cython.longlong,
) -> int | None:
    """Pass the nested call using exact cleanup or a proven word replacement."""
    window: object
    window = _nested_call_argument_window_8616(function, insns, call_idx, sink_idx)
    if window is None:
        return None
    call_idx, argument_bytes = window
    scan = call_idx - 1
    skipped_transparents = 0
    total = 0
    while scan >= 0:
        insn = insns[scan]
        if _mnemonic(insn).startswith("push") and not _is_segment_register_push_8616(insn):
            total += _push_arg_width(insn)
            scan -= 1
            skipped_transparents = 0
            if total == argument_bytes:
                if os.environ.get("INERTIA_DEBUG_CALLSITE_SUMMARY"):
                    log.warning(
                        "[callsite-window] nested-call rewind accepted callsite=%#x argument_bytes=%d rewound_to=%d",
                        _instruction_address_8616(insns[call_idx]) or -1,
                        argument_bytes,
                        scan,
                    )
                return scan
            if total > argument_bytes:
                if os.environ.get("INERTIA_DEBUG_CALLSITE_SUMMARY"):
                    log.warning(
                        "[callsite-window] nested-call rewind refused callsite=%#x reason=overshoot argument_bytes=%d total=%d",
                        _instruction_address_8616(insns[call_idx]) or -1,
                        argument_bytes,
                        total,
                    )
                return None
            continue
        if skipped_transparents < 12 and _transparent_between_push_args_8616(insn):
            skipped_transparents += 1
            scan -= 1
            continue
        if os.environ.get("INERTIA_DEBUG_CALLSITE_SUMMARY"):
            log.warning(
                "[callsite-window] nested-call rewind refused callsite=%#x reason=barrier argument_bytes=%d total=%d",
                _instruction_address_8616(insns[call_idx]) or -1,
                argument_bytes,
                total,
            )
        return None
    return None


@cython.locals(call_idx=object, project=object)
def _linear_window_insns_for_callsite_8616(function: object, callsite_addr: cython.longlong) -> tuple[object, ...]:
    project = _dynamic_callsite_getattr_8616(function, "project", None)
    if project is None:
        return ()
    start = _dynamic_callsite_getattr_8616(function, "addr", None)
    block_addrs = tuple(sorted(_dynamic_callsite_getattr_8616(function, "block_addrs_set", ()) or ()))
    if not isinstance(start, int) or start > callsite_addr:
        starts = [addr for addr in iter(block_addrs) if isinstance(addr, int) and addr <= callsite_addr]
        start = starts[0] if starts else None
    if not isinstance(start, int) or start > callsite_addr:
        if os.environ.get("INERTIA_DEBUG_CALLSITE_SUMMARY"):
            log.warning(
                "[callsite-window] callsite=%#x cleanup-linear refused start=%r blocks=%r",
                callsite_addr,
                start,
                tuple(hex(addr) for addr in iter(block_addrs[:12])),
            )
        return ()
    size = max(callsite_addr - start + 16, 16)
    try:
        block = project.factory.block(
            start,
            size=size,
            num_inst=max(callsite_addr - start + 8, 8),
            strict_block_end=False,
            opt_level=0,
        )
    except Exception as ex:
        log.debug("callsite cleanup linear-window decode failed start=%#x callsite=%#x: %s", start, callsite_addr, ex)
        return ()
    insns = tuple(_dynamic_callsite_getattr_8616(_dynamic_callsite_getattr_8616(block, "capstone", None), "insns", ()) or ())
    call_idx = _find_call_index(insns, callsite_addr)
    if os.environ.get("INERTIA_DEBUG_CALLSITE_SUMMARY"):
        log.warning(
            "[callsite-window] callsite=%#x cleanup-linear start=%#x count=%d call_idx=%r",
            callsite_addr,
            start,
            len(insns),
            call_idx,
        )
    if call_idx is None:
        return ()
    return insns


@cython.ccall
def _function_cfg_instruction_inventory_8616(function: object) -> tuple[object, ...]:
    """Return the address-ordered Capstone instructions owned by one function CFG."""
    return tuple(decoded_function_instructions_8616(function))


def _callee_saved_frame_push_addresses_8616(function: object) -> frozenset[int]:
    """Return exact prologue PUSH addresses restored by every decoded epilogue."""
    insn: object
    ret_index: object
    insns = _function_cfg_instruction_inventory_8616(function)
    if not insns:
        return frozenset()

    callee_saved = MSC16_CALLEE_SAVED_GENERAL_REGISTERS_8616 | {
        "ds",
        "es",
        "fs",
        "gs",
    }
    restored_by_return: list[set[str]] = []
    for ret_index, insn in enumerate(insns):
        if not _mnemonic(insn).startswith("ret"):
            continue
        restored_by_return.append(
            _restored_registers_before_ret_8616(insns, ret_index, callee_saved)
        )

    if not restored_by_return or any(not restored for restored in iter(restored_by_return)):
        return frozenset()
    restored_on_all_paths = set.intersection(*restored_by_return)
    if not restored_on_all_paths:
        return frozenset()
    return _restored_push_addresses_8616(insns, restored_on_all_paths)


@cython.ccall
def _restored_registers_before_ret_8616(
    insns: tuple[object, ...], ret_index: cython.longlong, callee_saved: frozenset[str] | set[str]
) -> set[str]:
    """Census callee-saved registers restored immediately before one RET."""
    reg_name: object
    restored: set[str] = set()
    scan = ret_index - 1
    while scan >= 0:
        candidate = insns[scan]
        mnemonic = _mnemonic(candidate)
        operands = _instruction_operands(candidate)
        if mnemonic == "pop" and len(operands) == 1:
            reg_name = _operand_reg_name(candidate, operands[0])
            if reg_name == "bp":
                scan -= 1
                continue
            if reg_name is not None and reg_name in callee_saved:
                restored.add(reg_name)
                scan -= 1
                continue
        if mnemonic == "leave":
            scan -= 1
            continue
        if mnemonic == "mov" and len(operands) == 2 and (
            _operand_reg_name(candidate, operands[0]) == "sp"
            and _operand_reg_name(candidate, operands[1]) == "bp"
        ):
            scan -= 1
            continue
        if mnemonic in {"nop", "clc", "cmc", "stc"}:
            scan -= 1
            continue
        break
    return restored


@cython.ccall
def _restored_push_addresses_8616(
    insns: tuple[object, ...], restored_on_all_paths: set[str]
) -> frozenset[cython.longlong]:
    """Return the first PUSH address per register restored on every path."""
    reg_name: object
    insn: object
    push_by_register: dict[str, cython.longlong] = {}
    for insn in insns:
        if _mnemonic(insn) != "push":
            continue
        operands = _instruction_operands(insn)
        if len(operands) != 1:
            continue
        reg_name = _operand_reg_name(insn, operands[0])
        address = _instruction_address_8616(insn)
        if reg_name is not None and reg_name in restored_on_all_paths and isinstance(address, int):
            push_by_register.setdefault(reg_name, address)
    return frozenset(push_by_register.values())


def _cross_call_saved_push_addresses_8616(
    function: object,
    callsite_addr: cython.longlong,
    candidate_push_addrs: frozenset[int],
    request_cache: CallsiteSummaryRequestCache8616 | None,
) -> frozenset[cython.longlong]:
    """Return register pushes restored after a second proven returning call."""
    call_evidence: object
    call_idx: object
    push_idx: object
    register: object
    push_addr: object
    if not candidate_push_addrs:
        return frozenset()
    insns = _function_cfg_instruction_inventory_8616(function)
    call_idx = _find_call_index(insns, callsite_addr)
    if call_idx is None or call_idx == 0:
        return frozenset()
    frame_push = insns[call_idx - 1]
    frame_operands = _instruction_operands(frame_push)
    if (
        _mnemonic(frame_push) != "push"
        or len(frame_operands) != 1
        or _operand_reg_name(frame_push, frame_operands[0]) != "cs"
    ):
        return frozenset()
    call_evidence = _callee_terminal_stack_evidence_8616(
        function,
        insns[call_idx],
        request_cache=request_cache,
    )
    if (
        call_evidence is None
        or call_evidence.consistent_cleanup != 0
        or call_evidence.consistent_return_frame_kind
        is not TerminalReturnFrameKind8616.FAR
    ):
        return frozenset()

    saved: set[cython.longlong] = set()
    for push_addr in candidate_push_addrs:
        push_idx = next(
            (
                index
                for index, insn in builtins.iter(enumerate(insns[:call_idx]))
                if operator.eq(_instruction_address_8616(insn), push_addr)
            ),
            None,
        )
        if push_idx is None:
            continue
        operands = _instruction_operands(insns[push_idx])
        register = (
            _operand_reg_name(insns[push_idx], operands[0])
            if _mnemonic(insns[push_idx]) == "push" and len(operands) == 1
            else None
        )
        if register is None or register not in MSC16_CALLER_SAVED_GENERAL_REGISTERS_8616:
            continue
        if _push_crossed_call_restored_8616(
            function, insns, call_idx, register, request_cache
        ):
            saved.add(push_addr)
    return frozenset(saved)


@cython.ccall
def _nested_far_call_crossed_8616(
    function: object,
    insns: tuple[object, ...],
    scan: cython.longlong,
    request_cache: CallsiteSummaryRequestCache8616 | None,
) -> cython.bint:
    """Return whether insn[scan+1] is a proven zero-cleanup far call."""
    nested_evidence: object
    nested_evidence = _callee_terminal_stack_evidence_8616(
        function,
        insns[scan + 1],
        request_cache=request_cache,
    )
    return (
        nested_evidence is not None
        and nested_evidence.consistent_cleanup == 0
        and nested_evidence.consistent_return_frame_kind
        is TerminalReturnFrameKind8616.FAR
    )


@cython.ccall
def _push_crossed_call_restored_8616(
    function: object,
    insns: tuple[object, ...],
    call_idx: cython.longlong,
    register: str,
    request_cache: CallsiteSummaryRequestCache8616 | None,
) -> cython.bint:
    """Return whether a pushed register is restored after a proven nested call."""
    nested_evidence: object
    scan = call_idx + 1
    crossed_call = False
    while scan < len(insns):
        insn = insns[scan]
        mnemonic = _mnemonic(insn)
        operands = _instruction_operands(insn)
        if mnemonic == "push" and len(operands) == 1:
            pushed_register = _operand_reg_name(insn, operands[0])
            if (
                pushed_register == "cs"
                and scan + 1 < len(insns)
                and is_x86_16_call_mnemonic_8616(_mnemonic(insns[scan + 1]))
                and _nested_far_call_crossed_8616(function, insns, scan, request_cache)
            ):
                crossed_call = True
                scan += 2
                continue
            break
        if is_x86_16_call_mnemonic_8616(mnemonic):
            nested_evidence = _callee_terminal_stack_evidence_8616(
                function,
                insn,
                request_cache=request_cache,
            )
            if nested_evidence is None or nested_evidence.consistent_cleanup != 0:
                break
            crossed_call = True
            scan += 1
            continue
        if mnemonic == "pop" and len(operands) == 1:
            return crossed_call and operator.eq(_operand_reg_name(insn, operands[0]), register)
        if (
            mnemonic.startswith(("push", "pop", "ret", "j", "loop"))
            or mnemonic in {"enter", "leave", "iret"}
            or (
                operands
                and _operand_reg_name(insn, operands[0]) in {"sp", "esp"}
            )
        ):
            break
        scan += 1
    return False


def _filter_callee_saved_frame_pushes_8616(
    function: object,
    callsite_addr: cython.longlong,
    widths: tuple[int, ...],
    sources: tuple[_CallsiteTuple8616 | None, ...],
    instruction_addrs: tuple[int, ...],
    request_cache: CallsiteSummaryRequestCache8616 | None,
) -> tuple[tuple[cython.longlong, ...], tuple[_CallsiteTuple8616 | None, ...], tuple[cython.longlong, ...]]:
    """Remove only push/pop-proven frame saves from physical call arguments."""
    if not widths or operator.ne(len(widths), len(sources)) or operator.ne(len(widths), len(instruction_addrs)):
        return widths, sources, instruction_addrs
    frame_push_addrs = (
        _callee_saved_frame_push_addresses_8616(function)
        if request_cache is None
        else request_cache.callee_saved_frame_pushes(
            function,
            lambda: _callee_saved_frame_push_addresses_8616(function),
        )
    )
    cross_call_saved_push_addrs = _cross_call_saved_push_addresses_8616(
        function,
        callsite_addr,
        frozenset(instruction_addrs),
        request_cache,
    )
    saved_push_addrs = frame_push_addrs | cross_call_saved_push_addrs
    if not saved_push_addrs:
        return widths, sources, instruction_addrs
    kept = tuple(index for index, address in builtins.iter(enumerate(instruction_addrs)) if address not in saved_push_addrs)
    return (
        tuple(widths[index] for index in iter(kept)),
        tuple(sources[index] for index in iter(kept)),
        tuple(instruction_addrs[index] for index in iter(kept)),
    )


def _collect_push_args_before_call(
    function: object,
    insns: tuple[object, ...],
    idx: cython.longlong,
    cleanup: int | None = None,
) -> tuple[int, ...]:
    def _impl() -> tuple[cython.longlong, ...]:
        rewound: object
        target_total: object
        widths: list[cython.longlong] = []
        scan = idx - 1
        skipped_transparents = 0
        skipped_call_segment = False
        target_total = cleanup if isinstance(cleanup, int) and cleanup > 0 else None
        while scan >= 0:
            insn = insns[scan]
            if _mnemonic(insn).startswith("push"):
                if not widths and _is_segment_register_push_8616(insn):
                    skipped_call_segment = True
                    scan -= 1
                    continue
                widths.append(_push_arg_width(insn))
                scan -= 1
                if target_total is not None and sum(widths) >= target_total:
                    break
                continue
            if not widths and skipped_call_segment and _transparent_between_push_args_8616(insn):
                scan -= 1
                continue
            if widths and skipped_transparents < 8 and _transparent_between_push_args_8616(insn):
                skipped_transparents += 1
                scan -= 1
                continue
            if (
                widths
                and target_total is not None
                and sum(widths) < target_total
                and _nested_argument_rewind_barrier_8616(insn)
            ):
                rewound = _rewind_nested_call_args_8616(function, insns, scan, idx)
                if rewound is not None and rewound < scan:
                    scan = rewound
                    skipped_transparents = 0
                    continue
            break
        widths.reverse()
        return tuple(widths)

    return _impl()


@cython.ccall
def _push_arg_source(insn: object) -> _CallsiteTuple8616 | None:
    mem: object
    operands = _instruction_operands(insn)
    if len(operands) != 1:
        return None
    operand = operands[0]
    reg_name = _operand_reg_name(insn, operand)
    if reg_name in {"cs", "ds", "es", "ss"}:
        return (CallsitePushSourceKind8616.SEGMENT.value, reg_name)
    mem = _operand_mem_value_8616(operand)
    if mem is not None:
        base = _dynamic_callsite_getattr_8616(mem, "base", None)
        disp = _dynamic_callsite_getattr_8616(mem, "disp", None)
        if isinstance(base, int) and isinstance(disp, int):
            base_name = _operand_reg_name(insn, type("_PushMemOperand", (), {"reg": base})())
            index = int(_dynamic_callsite_getattr_8616(mem, "index", 0) or 0)
            if base_name == "bp" and int(_dynamic_callsite_getattr_8616(mem, "index", 0) or 0) == 0:
                return (CallsitePushSourceKind8616.BP_VALUE.value, int(disp), _push_arg_width(insn))
            if not base_name and index == 0:
                width = _dynamic_callsite_getattr_8616(operand, "size", None)
                return (
                    CallsitePushSourceKind8616.GLOBAL_VALUE.value,
                    int(disp),
                    int(width) if isinstance(width, int) and width > 0 else 2,
                )
    imm = _operand_imm_value(operand)
    if isinstance(imm, int):
        return (CallsitePushSourceKind8616.IMMEDIATE.value, imm)
    return None


@cython.ccall
def _call_target_source_8616(insn: object) -> _CallsiteTuple8616 | None:
    mem: object
    operands = _instruction_operands(insn)
    if len(operands) != 1:
        return None
    operand = operands[0]
    mem = _operand_mem_value_8616(operand)
    if mem is not None:
        base = _dynamic_callsite_getattr_8616(mem, "base", None)
        disp = _dynamic_callsite_getattr_8616(mem, "disp", None)
        if isinstance(base, int) and isinstance(disp, int):
            base_name = _operand_reg_name(insn, type("_CallMemOperand", (), {"reg": base})())
            if base_name == "bp" and int(_dynamic_callsite_getattr_8616(mem, "index", 0) or 0) == 0:
                width = _dynamic_callsite_getattr_8616(operand, "size", None)
                if isinstance(width, int) and width > 0:
                    return ("bp", int(disp), int(width))
                return ("bp", int(disp))
    reg_name = _operand_reg_name(insn, operand)
    if isinstance(reg_name, str) and reg_name:
        return ("reg", reg_name)
    imm = _operand_imm_value(operand)
    if isinstance(imm, int):
        return ("imm", imm)
    return None


@cython.ccall
def _source_from_bp_mem_operand_8616(insn: object, operand: object, *, address: cython.bint) -> _CallsiteTuple8616 | None:
    mem: object
    mem = _operand_mem_value_8616(operand)
    if mem is None:
        return None
    base = _dynamic_callsite_getattr_8616(mem, "base", None)
    disp = _dynamic_callsite_getattr_8616(mem, "disp", None)
    if isinstance(base, int) and isinstance(disp, int):
        base_name = _operand_reg_name(insn, type("_SourceMemOperand", (), {"reg": base})())
        index = int(_dynamic_callsite_getattr_8616(mem, "index", 0) or 0)
        if base_name == "bp" and index == 0:
            kind = CallsitePushSourceKind8616.BP_ADDRESS if address else CallsitePushSourceKind8616.BP_VALUE
            if address:
                return (kind.value, int(disp))
            width = _dynamic_callsite_getattr_8616(operand, "size", None)
            return (kind.value, int(disp), int(width)) if isinstance(width, int) and width > 0 else None
        if base_name == "bp" and address and index != 0:
            index_name = _operand_reg_name(insn, type("_SourceMemOperand", (), {"reg": index})())
            scale = int(_dynamic_callsite_getattr_8616(mem, "scale", 1) or 1)
            if isinstance(index_name, str) and index_name not in {"sp", "bp", "ss", "ds", "es", "cs"}:
                return (CallsitePushSourceKind8616.BP_INDEX_ADDRESS.value, int(disp), index_name, scale)
    return None


@cython.ccall
def _source_from_mov_operand(insn: object, operand: object) -> _CallsiteTuple8616 | None:
    bp_source: object
    mem: object
    imm = _operand_imm_value(operand)
    if isinstance(imm, int):
        return (CallsitePushSourceKind8616.IMMEDIATE.value, imm)
    bp_source = _source_from_bp_mem_operand_8616(insn, operand, address=False)
    if bp_source is not None:
        return bp_source
    mem = _operand_mem_value_8616(operand)
    if mem is None:
        return None
    base = _dynamic_callsite_getattr_8616(mem, "base", None)
    disp = _dynamic_callsite_getattr_8616(mem, "disp", None)
    index = int(_dynamic_callsite_getattr_8616(mem, "index", 0) or 0)
    if isinstance(base, int) and isinstance(disp, int):
        base_name = _operand_reg_name(insn, type("_SourceGlobalMemOperand", (), {"reg": base})())
        if not base_name and index == 0:
            width = _dynamic_callsite_getattr_8616(operand, "size", None)
            return (
                CallsitePushSourceKind8616.GLOBAL_VALUE.value,
                int(disp),
                int(width) if isinstance(width, int) and width > 0 else 2,
            )
    return None


@cython.ccall
def _ax_immediate_before_one_operand_mul_8616(insns: tuple[object, ...], mul_idx: cython.longlong) -> int | None:
    scan = mul_idx - 1
    skipped = 0
    while scan >= 0 and skipped < 4:
        insn = insns[scan]
        mnemonic = _mnemonic(insn)
        operands = _instruction_operands(insn)
        if mnemonic == "mov" and len(operands) == 2 and _operand_reg_name(insn, operands[0]) == "ax":
            value = _operand_imm_value(operands[1])
            return int(value) if isinstance(value, int) else None
        if mnemonic in {"cwd", "nop"}:
            skipped += 1
            scan -= 1
            continue
        return None
    return None


@cython.ccall
def _source_from_lea_operand_8616(insn: object, operand: object) -> _CallsiteTuple8616 | None:
    return _source_from_bp_mem_operand_8616(insn, operand, address=True)


@cython.ccall
def _indexed_global_source_from_mov_operand_8616(insns: tuple[object, ...], mov_idx: cython.longlong, insn: object, operand: object) -> _CallsiteTuple8616 | None:
    mem: object
    mem = _operand_mem_value_8616(operand)
    if mem is None:
        return None
    base = _dynamic_callsite_getattr_8616(mem, "base", None)
    disp = _dynamic_callsite_getattr_8616(mem, "disp", None)
    index = int(_dynamic_callsite_getattr_8616(mem, "index", 0) or 0)
    if not (isinstance(base, int) and isinstance(disp, int) and index == 0):
        return None
    base_name = _operand_reg_name(insn, type("_IndexedGlobalMemOperand", (), {"reg": base})())
    if not isinstance(base_name, str) or not base_name or base_name in {"sp", "bp", "ss", "ds", "es", "cs"}:
        return None
    return _indexed_global_base_scan_8616(insns, mov_idx, operand, base_name, int(disp))


@cython.ccall
def _indexed_global_base_scan_8616(
    insns: tuple[object, ...],
    mov_idx: cython.longlong,
    operand: object,
    base_name: str,
    disp: cython.longlong,
) -> _CallsiteTuple8616 | None:
    """Scan backward for the base-register MOV while collecting index ops."""
    base_source: object
    scan = mov_idx - 1
    skipped = 0
    ops: list[tuple[str, object]] = []
    while scan >= 0 and skipped < 8:
        prev = insns[scan]
        mnemonic = _mnemonic(prev)
        operands = _instruction_operands(prev)
        if mnemonic == "mov" and len(operands) == 2 and operator.eq(_operand_reg_name(prev, operands[0]), base_name):
            base_source = _source_from_mov_operand(prev, operands[1])
            if base_source is None:
                return None
            width = _dynamic_callsite_getattr_8616(operand, "size", None)
            return (
                CallsitePushSourceKind8616.GLOBAL_INDEX_VALUE.value,
                int(disp),
                int(width) if isinstance(width, int) and width > 0 else 2,
                base_source,
                tuple(reversed(ops)),
            )
        if (
            mnemonic in {"add", "sub", "shl", "shr"}
            and len(operands) == 2
            and operator.eq(_operand_reg_name(prev, operands[0]), base_name)
        ):
            value = _operand_imm_value(operands[1])
            if not isinstance(value, int):
                return None
            op = {
                "add": CallsitePushExprOp8616.ADD,
                "sub": CallsitePushExprOp8616.SUB,
                "shl": CallsitePushExprOp8616.SHL,
                "shr": CallsitePushExprOp8616.SHR,
            }[mnemonic]
            ops.append((op.value, value))
            scan -= 1
            skipped += 1
            continue
        if _mnemonic(prev).startswith("push") and _is_segment_register_push_8616(prev):
            scan -= 1
            skipped += 1
            continue
        prev_mnemonic = _mnemonic(prev)
        if is_x86_16_call_mnemonic_8616(prev_mnemonic) or prev_mnemonic.startswith(("push", "pop", "ret", "jmp")):
            return None
        if not _transparent_between_push_args_8616(prev):
            return None
        skipped += 1
        scan -= 1
    return None


@cython.ccall
def _segmented_indirect_source_from_operand_8616(
    insns: tuple[object, ...],
    operand_idx: cython.longlong,
    insn: object,
    operand: object,
) -> _CallsiteTuple8616 | None:
    """Describe a memory value loaded through a proven register address.

    The returned source preserves segmented-memory identity instead of
    misclassifying argument- or local-derived addresses as globals.
    """
    address_source: object
    mem: object
    mem = _operand_mem_value_8616(operand)
    if mem is None:
        return None
    base = _dynamic_callsite_getattr_8616(mem, "base", None)
    index = int(_dynamic_callsite_getattr_8616(mem, "index", 0) or 0)
    disp = _dynamic_callsite_getattr_8616(mem, "disp", None)
    if not (isinstance(base, int) and index == 0 and isinstance(disp, int)):
        return None
    base_name = _operand_reg_name(insn, type("_SegmentedIndirectMemOperand", (), {"reg": base})())
    if not isinstance(base_name, str) or base_name in {"", "sp", "bp", "ss", "ds", "es", "cs"}:
        return None
    address_context_idx = operand_idx
    while address_context_idx > 0 and _mnemonic(insns[address_context_idx - 1]).startswith("push"):
        address_context_idx -= 1
    address_source = _register_source_from_context_8616(insns, address_context_idx, base_name)
    if address_source is None:
        return None
    if disp:
        address_source = (
            CallsitePushSourceKind8616.EXPR.value,
            address_source,
            ((CallsitePushExprOp8616.ADD.value, int(disp)),),
        )
    segment_id = int(_dynamic_callsite_getattr_8616(mem, "segment", 0) or 0)
    segment_name = (
        _operand_reg_name(insn, type("_SegmentedIndirectSegmentOperand", (), {"reg": segment_id})())
        if segment_id
        else "ds"
    )
    if segment_name not in {"cs", "ds", "es", "ss"}:
        return None
    width = _dynamic_callsite_getattr_8616(operand, "size", None)
    if not isinstance(width, int) or width not in {1, 2, 4}:
        return None
    return (
        CallsitePushSourceKind8616.SEGMENTED_INDIRECT_VALUE.value,
        segment_name,
        width,
        address_source,
    )


@dataclasses.dataclass(frozen=True, )
class _RegisterScanStep8616:
    """One matched backward register-scan arm outcome."""

    advance: cython.bint
    result: _CallsiteTuple8616 | None = None


#: Unrelated instructions the register-source scan may step over.
_REGISTER_SOURCE_SCAN_MAX_SKIPS: cython.longlong = 8
#: The pushed-register scan stops sooner: each crossed PUSH can own another argument.
_PUSH_ARG_SOURCE_SCAN_MAX_SKIPS: cython.longlong = 6


@cython.dataclasses.dataclass()
class _RegisterSourceScan8616:
    """Backward scan state for decoded register-source tracing."""

    insns: tuple[object, ...]
    reg_name: str
    depth: cython.longlong
    scan: cython.longlong
    skipped: cython.longlong = 0
    ops: list[tuple[str, object]] = field(default_factory=list)
    source_regs: set[str] = field(init=False)

    def __post_init__(self) -> None:
        self.source_regs = {self.reg_name}

    def _max_skips(self) -> cython.longlong:
        """Count of unrelated instructions this scan may step over.

        A Cython dataclass turns an annotated class-body assignment into an
        instance attribute, so a per-class limit is a method: a ``ClassVar``
        here would be unset on instances built by a stdlib dataclass subclass.
        """
        return _REGISTER_SOURCE_SCAN_MAX_SKIPS

    @cython.ccall
    def _folded(self, source: _CallsiteTuple8616) -> _RegisterScanStep8616:
        folded = source if not self.ops else (
            CallsitePushSourceKind8616.EXPR.value, source, tuple(reversed(self.ops)),
        )
        return _RegisterScanStep8616(advance=False, result=folded)

    @cython.ccall
    def _cwd_high_word_arm(
        self, insn: object, mnemonic: str, operands: object,
    ) -> _RegisterScanStep8616 | None:
        ax_source: object
        del insn, operands
        if self.reg_name != "dx" or mnemonic not in {"cwd", "cdq"}:
            return None
        ax_source = _register_source_from_context_8616(
            self.insns, self.scan, "ax", depth=self.depth + 1,
        )
        if ax_source is None:
            return _RegisterScanStep8616(advance=False)
        high_source = (
            CallsitePushSourceKind8616.EXPR.value,
            ax_source,
            ((CallsitePushExprOp8616.SIGN_EXT_HI.value, 16),),
        )
        return self._folded(high_source)

    @cython.ccall
    def _cbw_low_byte_arm(
        self, insn: object, mnemonic: str, operands: object,
    ) -> _RegisterScanStep8616 | None:
        del insn, operands
        if self.reg_name != "ax" or mnemonic not in {"cbw", "cwde"}:
            return None
        self.source_regs.add("al")
        return _RegisterScanStep8616(advance=True)

    @cython.ccall
    def _mov_dest_arm(
        self, insn: object, mnemonic: str, operands: tuple[object, ...],
    ) -> _RegisterScanStep8616 | None:
        base_source: object
        if (
            mnemonic != "mov" or len(operands) != 2
            or _operand_reg_name(insn, operands[0]) not in self.source_regs
        ):
            return None
        base_source = _mov_rhs_source_8616(
            self.insns, self.scan, insn, operands[1], self.source_regs, self.depth,
        )
        if base_source is None:
            return _RegisterScanStep8616(advance=False)
        if (
            "al" in self.source_regs
            and len(base_source) == 2
            and operator.eq(base_source[0], CallsitePushSourceKind8616.BP_VALUE.value)
        ):
            base_source = (*base_source, 1)
        return self._folded(base_source)

    @cython.ccall
    def _zero_source_arm(
        self, insn: object, mnemonic: object, operands: object,
    ) -> _RegisterScanStep8616 | None:
        zero_source: object
        del mnemonic, operands
        zero_source = _zeroing_register_source_8616(insn, self.source_regs)
        if zero_source is None:
            return None
        return self._folded(zero_source)

    @cython.ccall
    def _accumulating_op_arm(
        self, insn: object, mnemonic: str, operands: tuple[object, ...],
    ) -> _RegisterScanStep8616 | None:
        if (
            len(operands) != 2
            or operator.ne(_operand_reg_name(insn, operands[0]), self.reg_name)
        ):
            return None
        if mnemonic in {"adc", "add", "sbb", "sub"}:
            return self._arith_op_step(insn, mnemonic, operands[1])
        if mnemonic in {"sar", "shl", "shr"}:
            return self._imm_op_step(
                mnemonic, operands[1],
                {
                    "sar": CallsitePushExprOp8616.SAR,
                    "shl": CallsitePushExprOp8616.SHL,
                    "shr": CallsitePushExprOp8616.SHR,
                },
            )
        if mnemonic in {"and", "or", "xor"}:
            return self._imm_op_step(
                mnemonic, operands[1],
                {
                    "and": CallsitePushExprOp8616.AND,
                    "or": CallsitePushExprOp8616.OR,
                    "xor": CallsitePushExprOp8616.XOR,
                },
            )
        return None

    @cython.ccall
    def _arith_op_step(
        self, insn: object, mnemonic: str, rhs: object,
    ) -> _RegisterScanStep8616:
        rhs_source: object
        value = _operand_imm_value(rhs)
        if isinstance(value, int):
            op = {
                "adc": CallsitePushExprOp8616.ADC,
                "add": CallsitePushExprOp8616.ADD,
                "sbb": CallsitePushExprOp8616.SBB,
                "sub": CallsitePushExprOp8616.SUB,
            }[mnemonic]
            self.ops.append((op.value, value))
            return _RegisterScanStep8616(advance=True)
        rhs_source = _mov_rhs_source_8616(
            self.insns, self.scan, insn, rhs, self.source_regs, self.depth,
        )
        if rhs_source is None:
            return _RegisterScanStep8616(advance=False)
        op = {
            "adc": CallsitePushExprOp8616.ADC_SOURCE,
            "add": CallsitePushExprOp8616.ADD_SOURCE,
            "sbb": CallsitePushExprOp8616.SBB_SOURCE,
            "sub": CallsitePushExprOp8616.SUB_SOURCE,
        }[mnemonic]
        self.ops.append((op.value, rhs_source))
        return _RegisterScanStep8616(advance=True)

    @cython.ccall
    def _imm_op_step(
        self, mnemonic: str, rhs: object, op_map: dict[str, CallsitePushExprOp8616],
    ) -> _RegisterScanStep8616:
        value = _operand_imm_value(rhs)
        if not isinstance(value, int):
            return _RegisterScanStep8616(advance=False)
        self.ops.append((op_map[mnemonic].value, value))
        return _RegisterScanStep8616(advance=True)

    @cython.ccall
    def _neg_not_arm(
        self, insn: object, mnemonic: str, operands: tuple[object, ...],
    ) -> _RegisterScanStep8616 | None:
        if (
            mnemonic not in {"neg", "not"} or len(operands) != 1
            or operator.ne(_operand_reg_name(insn, operands[0]), self.reg_name)
        ):
            return None
        width = cast(_CapstoneOperandSurface8616, operands[0]).size
        if mnemonic == "not" and width not in (1, 2, 4):
            return _RegisterScanStep8616(advance=False)
        operation = (CallsitePushExprOp8616.NEG.value, 0) if mnemonic == "neg" else (
            CallsitePushExprOp8616.XOR.value, (1 << (width * 8)) - 1,
        )
        self.ops.append(operation)
        return _RegisterScanStep8616(advance=True)

    @cython.ccall
    def _arms(
        self,
    ) -> tuple[
        Callable[[object, str, tuple[object, ...]], _RegisterScanStep8616 | None], ...,
    ]:
        """Return the ordered arm matchers tried for each instruction."""
        return (
            self._cwd_high_word_arm,
            self._cbw_low_byte_arm,
            self._mov_dest_arm,
            self._zero_source_arm,
            self._accumulating_op_arm,
            self._neg_not_arm,
        )

    @cython.ccall
    def _fallback_step(
        self, insn: object, mnemonic: str, operands: tuple[object, ...],
    ) -> _RegisterScanStep8616:
        """Resolve a scan step for instructions matched by no arm."""
        if _writes_byte_half_8616(insn, operands, self.reg_name):
            return _RegisterScanStep8616(advance=False)
        if mnemonic.startswith("push"):
            return _RegisterScanStep8616(advance=True)
        if (
            is_x86_16_call_mnemonic_8616(mnemonic)
            or mnemonic.startswith(("pop", "ret", "jmp"))
            or _instruction_writes_return_reg(
                insn, register_value_family_8616(self.reg_name),
            )
            or (self.ops and not _transparent_between_push_args_8616(insn))
        ):
            return _RegisterScanStep8616(advance=False)
        return _RegisterScanStep8616(advance=True)

    @cython.ccall
    def _step(self, insn: object) -> _RegisterScanStep8616:
        """Match one instruction against the scan arms in priority order."""
        step: object
        arm: object
        mnemonic = _mnemonic(insn)
        operands = _instruction_operands(insn)
        for arm in self._arms():
            step = arm(insn, mnemonic, operands)
            if step is not None:
                return step
        return self._fallback_step(insn, mnemonic, operands)

    @cython.ccall
    def run(self) -> _CallsiteTuple8616 | None:
        """Scan backward until a source is proven or evidence runs out."""
        max_skips: cython.longlong = self._max_skips()
        while self.scan >= 0 and self.skipped < max_skips:
            step = self._step(self.insns[self.scan])
            if not step.advance:
                return step.result
            self.scan -= 1
            self.skipped += 1
        return None


@dataclasses.dataclass()
class _PushArgSourceScan8616(_RegisterSourceScan8616):
    """Backward scan for a pushed register, with push/call-aware barriers."""

    def _max_skips(self) -> cython.longlong:
        """Count of unrelated instructions this scan may step over."""
        return _PUSH_ARG_SOURCE_SCAN_MAX_SKIPS

    def _mov_dest_arm(
        self, insn: object, mnemonic: str, operands: tuple[object, ...],
    ) -> _RegisterScanStep8616 | None:
        base_source: object
        if (
            mnemonic != "mov" or len(operands) != 2
            or _operand_reg_name(insn, operands[0]) not in self.source_regs
        ):
            return None
        word_registers = {"ax", "bx", "cx", "dx", "si", "di"}
        if _operand_is_reg(insn, operands[0], word_registers) and _operand_is_reg(insn, operands[1], word_registers):
            base_source = _mov_rhs_source_8616(
                self.insns, self.scan, insn, operands[1], self.source_regs, self.depth,
            )
        else:
            base_source = _source_from_mov_operand(insn, operands[1])
            if base_source is None:
                base_source = _indexed_global_source_from_mov_operand_8616(
                    self.insns, self.scan, insn, operands[1],
                )
        if base_source is None:
            return _RegisterScanStep8616(advance=False)
        if (
            "al" in self.source_regs
            and len(base_source) == 2
            and operator.eq(base_source[0], CallsitePushSourceKind8616.BP_VALUE.value)
        ):
            base_source = (*base_source, 1)
        return self._folded(base_source)

    def _lea_arm(
        self, insn: object, mnemonic: str, operands: tuple[object, ...],
    ) -> _RegisterScanStep8616 | None:
        base_source: object
        index_source: object
        if (
            mnemonic != "lea" or len(operands) != 2
            or operator.ne(_operand_reg_name(insn, operands[0]), self.reg_name)
        ):
            return None
        base_source = _source_from_lea_operand_8616(insn, operands[1])
        if base_source is None:
            return _RegisterScanStep8616(advance=False)
        if (
            isinstance(base_source, tuple)
            and len(base_source) >= 4
            and operator.eq(base_source[0], CallsitePushSourceKind8616.BP_INDEX_ADDRESS.value)
            and isinstance(base_source[2], str)
        ):
            index_source = _register_source_from_context_8616(
                self.insns, self.scan, base_source[2],
            )
            if index_source is not None:
                base_source = (*base_source, index_source)
        return self._folded(base_source)

    def _accumulating_op_arm(
        self, insn: object, mnemonic: str, operands: tuple[object, ...],
    ) -> _RegisterScanStep8616 | None:
        step: object
        step = super()._accumulating_op_arm(insn, mnemonic, operands)
        if step is not None:
            return step
        if len(operands) == 2 and operator.eq(_operand_reg_name(insn, operands[0]), self.reg_name):
            return _RegisterScanStep8616(advance=False)
        return None

    def _inc_dec_arm(
        self, insn: object, mnemonic: str, operands: tuple[object, ...],
    ) -> _RegisterScanStep8616 | None:
        if (
            mnemonic not in {"inc", "dec"} or len(operands) != 1
            or operator.ne(_operand_reg_name(insn, operands[0]), self.reg_name)
        ):
            return None
        self.ops.append(
            (
                CallsitePushExprOp8616.ADD.value if mnemonic == "inc"
                else CallsitePushExprOp8616.SUB.value,
                1,
            )
        )
        return _RegisterScanStep8616(advance=True)

    def _mul_arm(
        self, insn: object, mnemonic: str, operands: tuple[object, ...],
    ) -> _RegisterScanStep8616 | None:
        source: object
        if mnemonic not in {"mul", "imul"}:
            return None
        if len(operands) == 1 and self.reg_name == "ax":
            source = _source_from_mov_operand(insn, operands[0])
            factor = _ax_immediate_before_one_operand_mul_8616(self.insns, self.scan)
            if source is not None and isinstance(factor, int):
                return _RegisterScanStep8616(
                    advance=False,
                    result=(
                        CallsitePushSourceKind8616.EXPR.value,
                        source,
                        ((CallsitePushExprOp8616.MUL.value, factor), *tuple(reversed(self.ops))),
                    ),
                )
            return _RegisterScanStep8616(advance=False)
        if self.reg_name in {"ax", "dx"}:
            return _RegisterScanStep8616(advance=False)
        if len(operands) in {2, 3} and operator.eq(_operand_reg_name(insn, operands[0]), self.reg_name):
            return _RegisterScanStep8616(advance=False)
        return None

    def _arms(
        self,
    ) -> tuple[
        Callable[[object, str, tuple[object, ...]], _RegisterScanStep8616 | None], ...,
    ]:
        return (
            self._cwd_high_word_arm,
            self._cbw_low_byte_arm,
            self._mov_dest_arm,
            self._lea_arm,
            self._zero_source_arm,
            self._accumulating_op_arm,
            self._neg_not_arm,
            self._inc_dec_arm,
            self._mul_arm,
        )

    def _fallback_step(
        self, insn: object, mnemonic: str, operands: tuple[object, ...],
    ) -> _RegisterScanStep8616:
        if _writes_byte_half_8616(insn, operands, self.reg_name):
            return _RegisterScanStep8616(advance=False)
        if mnemonic.startswith("push"):
            sibling_reg = (
                _operand_reg_name(insn, operands[0]) if len(operands) == 1 else None
            )
            if _is_segment_register_push_8616(insn) or (
                isinstance(sibling_reg, str)
                and (
                    operator.eq(sibling_reg, self.reg_name)
                    or (self.reg_name in {"ax", "dx"} and sibling_reg in {"ax", "dx"})
                )
            ):
                return _RegisterScanStep8616(advance=True)
            return _RegisterScanStep8616(advance=False)
        if (
            is_x86_16_call_mnemonic_8616(mnemonic)
            or mnemonic.startswith(("pop", "ret", "jmp"))
            or not _transparent_between_push_args_8616(insn)
        ):
            return _RegisterScanStep8616(advance=False)
        return _RegisterScanStep8616(advance=True)


@cython.ccall
def _mov_rhs_source_8616(
    insns: tuple[object, ...],
    scan: cython.longlong,
    insn: object,
    rhs: object,
    source_regs: set[str],
    depth: cython.longlong,
) -> _CallsiteTuple8616 | None:
    """Resolve a non-immediate MOV/arith right operand to a push source."""
    source: object
    rhs_reg = _operand_reg_name(insn, rhs)
    if isinstance(rhs_reg, str) and rhs_reg and rhs_reg not in source_regs:
        return _register_source_from_context_8616(insns, scan, rhs_reg, depth=depth + 1)
    source = _source_from_mov_operand(insn, rhs)
    if source is None:
        source = _indexed_global_source_from_mov_operand_8616(insns, scan, insn, rhs)
    return source


@cython.ccall
def _register_source_from_context_8616(insns: tuple[object, ...], idx: cython.longlong, reg_name: str, *, depth: cython.longlong = 0) -> _CallsiteTuple8616 | None:
    """Trace a decoded register value through supported width-aware operations."""
    if depth > 4 or reg_name in {"sp", "bp", "ss", "ds", "es", "cs"}:
        return None
    return _RegisterSourceScan8616(
        insns=insns, reg_name=reg_name, depth=depth, scan=idx - 1,
    ).run()


@cython.ccall
def _zeroing_register_source_8616(insn: object, source_regs: set[str]) -> _CallsiteTuple8616 | None:
    lhs: object
    operands = _instruction_operands(insn)
    if len(operands) != 2:
        return None
    mnemonic = _mnemonic(insn)
    lhs = _operand_reg_name(insn, operands[0])
    if mnemonic == "mov" and lhs in source_regs and _operand_imm_value(operands[1]) == 0:
        return (CallsitePushSourceKind8616.IMMEDIATE.value, 0)
    if mnemonic not in {"sub", "xor"}:
        return None
    rhs = _operand_reg_name(insn, operands[1])
    if lhs is None or operator.ne(lhs, rhs) or lhs not in source_regs:
        return None
    return (CallsitePushSourceKind8616.IMMEDIATE.value, 0)


@cython.ccall
def _instruction_preserves_return_carrier_8616(insn: object, reg_name: str) -> cython.bint:
    """Prove that one instruction does not overwrite a return-value carrier."""
    mnemonic = _mnemonic(insn)
    if is_x86_16_call_mnemonic_8616(mnemonic) or mnemonic.startswith(("ret", "int")) or mnemonic in {
        "iret",
        "iretw",
        "jmp",
        "jmpw",
        "ljmp",
        "loop",
        "loope",
        "loopne",
        "loopnz",
        "loopz",
    }:
        return False
    family = register_value_family_8616(reg_name)
    capstone_insn = _capstone_insn(insn)
    try:
        _read_ids, written_ids = capstone_insn.regs_access()
        written_names = {capstone_insn.reg_name(reg_id).lower() for reg_id in iter(written_ids)}
    except Exception:
        # Dynamic Capstone boundary: reduced test doubles may not expose regs_access().
        written_names = set()
    if written_names:
        return bool(
            family.isdisjoint(written_names)
            or decoded_instruction_preserves_register_value_8616(insn, reg_name)
        )
    if mnemonic in {"aaa", "aad", "aam", "aas", "cbw", "cwd", "div", "idiv", "mul", "xlat", "xlatb"}:
        return False
    return not _instruction_writes_return_reg(insn, family)


@cython.ccall
def _transparent_return_arg_carrier_insn_8616(insn: object) -> cython.bint:
    """Recognize ABI cleanup that preserves an immediately forwarded return pair."""
    mnemonic = _mnemonic(insn)
    operands = _instruction_operands(insn)
    if mnemonic == "nop":
        return True
    if mnemonic == "add" and len(operands) == 2 and _operand_is_reg(insn, operands[0], {"sp", "esp"}):
        return _operand_imm_value(operands[1]) is not None
    return False


@cython.ccall
def _cfg_node_addr_8616(node: object) -> int | None:
    """Return a basic-block address across the third-party CFG boundary."""
    if isinstance(node, int) and not isinstance(node, bool):
        return node
    address = _dynamic_callsite_getattr_8616(node, "addr", None)
    return address if isinstance(address, int) and not isinstance(address, bool) else None


def _cfg_node_for_instruction_8616(graph: _DirectedGraphSurface8616, instruction_addr: cython.longlong) -> object | None:
    """Find the latest CFG block start that contains an instruction address."""
    candidates = [
        (node_addr, node)
        for node in iter(graph.nodes)
        if (node_addr := _cfg_node_addr_8616(node)) is not None and node_addr <= instruction_addr
    ]
    return max(candidates, key=lambda item: item[0])[1] if candidates else None


@cython.ccall
def _unique_cfg_predecessor_chain_8616(function: object, source_addr: cython.longlong, sink_addr: cython.longlong) -> cython.bint:
    """Prove that every path into the sink block passes through the source block."""
    graph_value: object
    sink: object
    source: object
    graph_value = _dynamic_callsite_getattr_8616(function, "graph", None)
    if graph_value is None:
        return False
    graph = cast(_DirectedGraphSurface8616, graph_value)
    source = _cfg_node_for_instruction_8616(graph, source_addr)
    sink = _cfg_node_for_instruction_8616(graph, sink_addr)
    if source is None or sink is None:
        return False
    if operator.eq(source, sink):
        return source_addr < sink_addr
    visited = {sink}
    current = sink
    while operator.ne(current, source):
        try:
            predecessors = tuple(graph.predecessors(current))
        except Exception:
            # Dynamic NetworkX/angr boundary: an unavailable predecessor view is unknown evidence.
            return False
        if len(predecessors) != 1 or predecessors[0] in visited:
            return False
        current = predecessors[0]
        visited.add(current)
    return True


@cython.ccall
def _return_carrier_path_is_proven_8616(
    function: object,
    insns: tuple[object, ...],
    call_idx: cython.longlong,
    push_idx: cython.longlong,
    pushed_reg: str,
) -> cython.bint:
    """Prove a no-clobber, unique-CFG path from a call return to a push."""
    insn: object
    call_addr = _instruction_address_8616(insns[call_idx])
    push_addr = _instruction_address_8616(insns[push_idx])
    if not isinstance(call_addr, int) or not isinstance(push_addr, int):
        return False
    saw_control_transfer = False
    for insn in insns[call_idx + 1 : push_idx]:
        mnemonic = _mnemonic(insn)
        if mnemonic.startswith("push"):
            operands = _instruction_operands(insn)
            sibling = _operand_reg_name(insn, operands[0]) if len(operands) == 1 else None
            if sibling in {"ax", "dx"}:
                continue
        if mnemonic.startswith("j"):
            operands = _instruction_operands(insn)
            target = _operand_imm_value(operands[0]) if len(operands) == 1 else None
            insn_addr = _instruction_address_8616(insn)
            if mnemonic in {"jmp", "jmpw", "ljmp"} or not isinstance(target, int):
                return False
            if not isinstance(insn_addr, int) or target < insn_addr:
                return False
            saw_control_transfer = True
            continue
        if not _instruction_preserves_return_carrier_8616(insn, pushed_reg):
            return False
    if not saw_control_transfer:
        return True
    return _unique_cfg_predecessor_chain_8616(function, call_addr, push_addr)


@cython.ccall
def _stable_stack_return_store_source_8616(
    function: object,
    insns: tuple[object, ...],
    call_idx: cython.longlong,
    push_idx: cython.longlong,
    callsite_addr: cython.longlong,
) -> tuple[str, int, int] | None:
    """Resolve unchanged AX provenance through its exact BP-local return store."""
    return_store: object
    insn: object
    return_store = _return_store_after_call(function, insns, call_idx, callsite_addr)
    if return_store is None or return_store[0] != "bp" or return_store[2] != 2:
        return None
    destination = return_store[1]
    matching_writes = 0
    for insn in insns[call_idx + 1 : push_idx]:
        operands = _instruction_operands(insn)
        if not operands or _mnemonic(insn) in {"cmp", "test", "lea", "push", "pushw", "pushd"}:
            continue
        base, displacement = _operand_mem_base_disp(insn, operands[0])
        if base == "bp" and displacement == destination:
            matching_writes += 1
    if matching_writes != 1:
        return None
    return (CallsitePushSourceKind8616.BP_VALUE.value, destination, 2)


@cython.ccall
def _preceding_proven_call_idx_8616(
    insns: tuple[object, ...], idx: cython.longlong, pushed_reg: str
) -> int | None:
    """Scan backward for the call whose return feeds the pushed register."""
    call_idx = idx - 1
    while call_idx >= 0:
        insn = insns[call_idx]
        if is_x86_16_call_mnemonic_8616(_mnemonic(insn)):
            break
        if _instruction_preserves_return_carrier_8616(insn, pushed_reg):
            call_idx -= 1
            continue
        if not _mnemonic(insn).startswith("push"):
            return None
        operands = _instruction_operands(insn)
        if len(operands) != 1:
            return None
        sibling_reg = _operand_reg_name(insn, operands[0])
        if sibling_reg not in {"ax", "dx"}:
            return None
        call_idx -= 1
    if call_idx < 0 or not is_x86_16_call_mnemonic_8616(_mnemonic(insns[call_idx])):
        return None
    return call_idx


@cython.ccall
def _observed_ax_dx_push_regs_8616(
    insns: tuple[object, ...], call_idx: cython.longlong, idx: cython.longlong
) -> set[str]:
    """Census AX/DX pushes between the proven call and the push index."""
    observed_regs: set[str] = set()
    scan = call_idx + 1
    while scan < len(insns):
        insn = insns[scan]
        if not _mnemonic(insn).startswith("push"):
            break
        operands = _instruction_operands(insn)
        if len(operands) != 1:
            break
        reg_name = _operand_reg_name(insn, operands[0])
        if reg_name not in {"ax", "dx"}:
            break
        observed_regs.add(reg_name)
        if scan >= idx and {"ax", "dx"} <= observed_regs:
            break
        scan += 1
    return observed_regs


@cython.ccall
def _return_register_push_source_from_context_8616(function: object, insns: tuple[object, ...], idx: cython.longlong, pushed_reg: str) -> _CallsiteTuple8616 | None:
    call_idx: object
    stack_source: object
    if pushed_reg not in {"ax", "dx"}:
        return None
    call_idx = _preceding_proven_call_idx_8616(insns, idx, pushed_reg)
    if call_idx is None:
        return None
    if not _return_carrier_path_is_proven_8616(function, insns, call_idx, idx, pushed_reg):
        return None

    observed_regs = _observed_ax_dx_push_regs_8616(insns, call_idx, idx)

    callsite_addr = _instruction_address_8616(insns[call_idx])
    if not isinstance(callsite_addr, int):
        return None
    return_shape = _return_shape_after_call(function, insns, call_idx, callsite_addr)
    if pushed_reg == "ax" and return_shape in {CallsiteReturnShape8616.AX, CallsiteReturnShape8616.DX_AX}:
        stack_source = _stable_stack_return_store_source_8616(function, insns, call_idx, idx, callsite_addr)
        if stack_source is not None:
            return stack_source
        return (CallsitePushSourceKind8616.RETURN_REGISTER.value, callsite_addr, pushed_reg)
    if pushed_reg == "dx" and return_shape is CallsiteReturnShape8616.DX_AX:
        return (CallsitePushSourceKind8616.RETURN_REGISTER.value, callsite_addr, pushed_reg)
    if {"ax", "dx"} <= observed_regs and pushed_reg in observed_regs:
        return (CallsitePushSourceKind8616.RETURN_REGISTER.value, callsite_addr, pushed_reg)
    return None


@cython.ccall
def _low_byte_mov_source_8616(
    insns: tuple[object, ...], scan: cython.longlong, insn: object, operands: tuple[object, ...]
) -> tuple[object, ...] | None:
    """Resolve a byte MOV right operand, widening BP sources to byte width."""
    low_source: object
    if _mnemonic(insn) != "mov" or len(operands) != 2:
        return None
    rhs_reg = _operand_reg_name(insn, operands[1])
    low_source = (
        _register_source_from_context_8616(insns, scan, rhs_reg, depth=1)
        if isinstance(rhs_reg, str) and rhs_reg
        else _source_from_mov_operand(insn, operands[1])
    )
    if low_source is None:
        low_source = _indexed_global_source_from_mov_operand_8616(insns, scan, insn, operands[1])
    if low_source is None:
        return None
    if len(low_source) == 2 and operator.eq(low_source[0], CallsitePushSourceKind8616.BP_VALUE.value):
        low_source = (*low_source, 1)
    return low_source


@cython.ccall
def _word_definition_source_8616(
    insn: object, operands: tuple[object, ...], register: str, low_source: _CallsiteTuple8616 | None,
) -> _CallsiteTuple8616 | None:
    """Join the word an instruction provably loads into ``register`` with a later low-byte write.

    Without a low-byte write this is an ordinary word push: it stays with the
    pushed-register scan and its own reach.
    """
    high_part: cython.longlong
    if low_source is None:
        return None
    zero = _zeroing_register_source_8616(insn, {register})
    word_immediate = 0 if zero is not None else None
    if (
        word_immediate is None
        and _mnemonic(insn) == "mov"
        and len(operands) == 2
        and _operand_reg_name(insn, operands[0]) == register
        and isinstance(immediate := _operand_imm_value(operands[1]), int)
    ):
        word_immediate = immediate & 0xFFFF
    if word_immediate is None:
        return None
    if (
        len(low_source) == 2
        and operator.eq(low_source[0], CallsitePushSourceKind8616.IMMEDIATE.value)
        and isinstance(low_source[1], int)
    ):
        return (
            CallsitePushSourceKind8616.IMMEDIATE.value,
            (word_immediate & 0xFF00) | (low_source[1] & 0xFF),
        )
    high_part = word_immediate & 0xFF00
    operations: tuple[tuple[str, int], ...] = ((CallsitePushExprOp8616.AND.value, 0xFF),)
    if high_part:
        operations = (*operations, (CallsitePushExprOp8616.OR.value, high_part))
    return (CallsitePushSourceKind8616.EXPR.value, low_source, operations)


@cython.ccall
@cython.locals(byte_parts=object)
def _zero_extended_byte_push_source_8616(
    insns: tuple[object, ...], idx: cython.longlong, pushed_reg: str
) -> tuple[object, ...] | None:
    """Recover a word PUSH whose low byte was rewritten after a proven word definition.

    The high byte comes from the last definition of the word register: a
    self-clearing instruction or a ``mov`` immediate (the byte after ``mov al``
    is whatever the earlier word load left there), or an explicit zeroing of
    the high byte. Any other definition leaves the high byte unproven.
    """
    byte_parts = {
        "ax": ("al", "ah"),
        "bx": ("bl", "bh"),
        "cx": ("cl", "ch"),
        "dx": ("dl", "dh"),
    }.get(pushed_reg)
    if byte_parts is None:
        return None
    low_reg, high_reg = byte_parts
    return _scan_byte_composed_push_8616(insns, idx, pushed_reg, low_reg, high_reg)


@cython.ccall
def _scan_byte_composed_push_8616(
    insns: tuple[object, ...], idx: cython.longlong, pushed_reg: str, low_reg: str, high_reg: str,
) -> _CallsiteTuple8616 | None:
    """Use the nearest byte writes and stop at an unaccounted register effect."""
    low_source: _CallsiteTuple8616 | None = None
    high_zeroed = False
    for scan in range(idx - 1, max(-1, idx - 9), -1):
        insn = insns[scan]
        mnemonic = _mnemonic(insn)
        operands = _instruction_operands(insn)
        destination = _destination_reg_8616(insn, operands)
        # An older MOV to the same low byte cannot affect the missing high byte.
        overwritten_mov = low_source is not None and mnemonic == "mov" and destination == low_reg
        if overwritten_mov or mnemonic.startswith("push"):
            continue
        if destination == pushed_reg:
            return _word_definition_source_8616(insn, operands, pushed_reg, low_source)
        if destination == high_reg:
            if _zeroing_register_source_8616(insn, {high_reg}) is None:
                return None
            high_zeroed = True
        elif destination == low_reg and mnemonic == "mov":
            low_source = _low_byte_mov_source_8616(insns, scan, insn, operands)
            if low_source is None:
                return None
        elif mnemonic.startswith(("pop", "ret", "j", "loop")) or not decoded_instruction_leaves_register_untouched_8616(
            insn, pushed_reg,
        ):
            return None
        if low_source is not None and high_zeroed:
            return (
                CallsitePushSourceKind8616.EXPR.value,
                low_source,
                ((CallsitePushExprOp8616.AND.value, 0xFF),),
            )
    return None


@cython.ccall
def _local_push_arg_source_8616(
    function: object, insns: tuple[object, ...], idx: cython.longlong
) -> _CallsiteTuple8616 | None:
    """Recover a PUSH value from same-block decoded provenance."""
    byte_source: object
    indexed_global_source: object
    pushed_reg: object
    return_source: object
    segmented_indirect_source: object
    source: object
    source = _push_arg_source(insns[idx])
    if source is not None:
        return source
    operands = _instruction_operands(insns[idx])
    if len(operands) != 1:
        return None
    indexed_global_source = _indexed_global_source_from_mov_operand_8616(insns, idx, insns[idx], operands[0])
    if indexed_global_source is not None:
        return indexed_global_source
    segmented_indirect_source = _segmented_indirect_source_from_operand_8616(
        insns, idx, insns[idx], operands[0]
    )
    if segmented_indirect_source is not None:
        return segmented_indirect_source
    pushed_reg = _operand_reg_name(insns[idx], operands[0])
    if pushed_reg is None or pushed_reg in {"sp", "bp", "ss", "ds", "es", "cs"}:
        return None
    return_source = _return_register_push_source_from_context_8616(function, insns, idx, pushed_reg)
    if return_source is not None:
        return return_source
    byte_source = _zero_extended_byte_push_source_8616(insns, idx, pushed_reg)
    if byte_source is not None:
        return byte_source
    return _PushArgSourceScan8616(
        insns=insns, reg_name=pushed_reg, depth=0, scan=idx - 1,
    ).run()


@cython.ccall
def _push_arg_source_from_context(
    function: object, insns: tuple[object, ...], idx: cython.longlong
) -> _CallsiteTuple8616 | None:
    """Recover a PUSH value from decoded local and cross-block provenance."""
    local_source: object
    pushed_reg: object
    local_source = _local_push_arg_source_8616(function, insns, idx)
    if local_source is not None:
        return local_source
    operands = _instruction_operands(insns[idx])
    if len(operands) != 1:
        return None
    pushed_reg = _operand_reg_name(insns[idx], operands[0])
    push_instruction_addr = _instruction_address_8616(insns[idx])
    if pushed_reg is None or not isinstance(push_instruction_addr, int):
        return None
    reaching: RegisterReachingSourceResult8616 = recover_callsite_register_source_8616(
        function,
        push_instruction_addr=push_instruction_addr,
        register=pushed_reg,
    )
    if reaching.verdict is RegisterReachingSourceVerdict8616.PROVEN:
        reaching_source: object = reaching.source
        return reaching_source if isinstance(reaching_source, tuple) else None
    if pushed_reg in MSC16_CALLEE_SAVED_GENERAL_REGISTERS_8616:
        return (CallsitePushSourceKind8616.REGISTER_VALUE.value, pushed_reg)
    return None


def _collect_push_arg_sources_before_call(
    function: object,
    insns: tuple[object, ...],
    idx: cython.longlong,
    cleanup: int | None = None,
) -> tuple[_CallsiteTuple8616 | None, ...]:
    def _impl() -> tuple[_CallsiteTuple8616 | None, ...]:
        rewound: object
        target_total: object
        sources: list[_CallsiteTuple8616 | None] = []
        scan = idx - 1
        skipped_transparents = 0
        skipped_call_segment = False
        total = 0
        target_total = cleanup if isinstance(cleanup, int) and cleanup > 0 else None
        while scan >= 0:
            insn = insns[scan]
            if _mnemonic(insn).startswith("push"):
                if not sources and _is_segment_register_push_8616(insn):
                    skipped_call_segment = True
                    scan -= 1
                    continue
                sources.append(_push_arg_source_from_context(function, insns, scan))
                total += _push_arg_width(insn)
                scan -= 1
                if target_total is not None and total >= target_total:
                    break
                continue
            if not sources and skipped_call_segment and _transparent_between_push_args_8616(insn):
                scan -= 1
                continue
            if sources and skipped_transparents < 8 and _transparent_between_push_args_8616(insn):
                skipped_transparents += 1
                scan -= 1
                continue
            if (
                sources
                and target_total is not None
                and total < target_total
                and _nested_argument_rewind_barrier_8616(insn)
            ):
                rewound = _rewind_nested_call_args_8616(function, insns, scan, idx)
                if rewound is not None and rewound < scan:
                    scan = rewound
                    skipped_transparents = 0
                    continue
            break
        sources.reverse()
        return tuple(sources)

    return _impl()


@cython.ccall
def _collect_push_arg_instruction_addrs_before_call(
    function: object,
    insns: tuple[object, ...],
    idx: cython.longlong,
    cleanup: int | None = None,
) -> tuple[cython.longlong, ...]:
    """Collect exact physical push addresses in execution order."""
    rewound: object
    target_total: object
    addresses: list[cython.longlong] = []
    scan = idx - 1
    skipped_transparents = 0
    skipped_call_segment = False
    total = 0
    target_total = cleanup if isinstance(cleanup, int) and cleanup > 0 else None
    while scan >= 0:
        insn = insns[scan]
        if _mnemonic(insn).startswith("push"):
            if not addresses and _is_segment_register_push_8616(insn):
                skipped_call_segment = True
                scan -= 1
                continue
            address = _instruction_address_8616(insn)
            if not isinstance(address, int):
                return ()
            addresses.append(address)
            total += _push_arg_width(insn)
            scan -= 1
            if target_total is not None and total >= target_total:
                break
            continue
        if not addresses and skipped_call_segment and _transparent_between_push_args_8616(insn):
            scan -= 1
            continue
        if addresses and skipped_transparents < 8 and _transparent_between_push_args_8616(insn):
            skipped_transparents += 1
            scan -= 1
            continue
        if (
            addresses
            and target_total is not None
            and total < target_total
            and _nested_argument_rewind_barrier_8616(insn)
        ):
            rewound = _rewind_nested_call_args_8616(function, insns, scan, idx)
            if rewound is not None and rewound < scan:
                scan = rewound
                skipped_transparents = 0
                continue
        break
    addresses.reverse()
    return tuple(addresses)


def _push_scan_reaches_block_entry_8616(
    insns: tuple[object, ...],
    call_idx: cython.longlong,
    push_instruction_addrs: tuple[int, ...],
) -> cython.bint:
    """Return whether backward argument scanning reaches this block's entry."""
    first_push_idx: object
    if not push_instruction_addrs:
        return False
    first_push_addr = push_instruction_addrs[0]
    first_push_idx = next(
        (idx for idx, insn in builtins.iter(enumerate(insns[:call_idx])) if operator.eq(_instruction_address_8616(insn), first_push_addr)),
        None,
    )
    return isinstance(first_push_idx, int) and all(
        _transparent_between_push_args_8616(insn) for insn in iter(insns[:first_push_idx])
    )


def _unresolved_entry_push_register_8616(
    insns: tuple[object, ...],
    sources: tuple[_CallsiteTuple8616 | None, ...],
    instruction_addrs: tuple[int, ...],
) -> tuple[str, int] | None:
    """Return a block-entry register PUSH whose source needs CFG joining."""
    push: object
    register: object
    if not sources or not instruction_addrs or sources[0] is not None:
        return None
    push_addr = instruction_addrs[0]
    push = next(
        (insn for insn in iter(insns) if operator.eq(_instruction_address_8616(insn), push_addr)),
        None,
    )
    if push is None:
        return None
    operands = _instruction_operands(push)
    register = _operand_reg_name(push, operands[0]) if len(operands) == 1 else None
    if register is None or register in {"sp", "bp", "ss", "ds", "es", "cs"}:
        return None
    return register, push_addr


@dataclasses.dataclass(frozen=True, )
class _PredecessorTraces8616:
    """Push and optional register-join trace collected from one predecessor."""

    push_trace: CallsitePushTrace8616
    register_trace: CallsiteRegisterJoinTrace8616 | None


def _predecessor_traces_8616(
    function: object,
    project: object,
    predecessor: object,
    sink_addr: cython.longlong,
    join_register: str | None,
    debug: cython.bint,
) -> _PredecessorTraces8616 | None:
    """Decode one predecessor block and collect its push/register traces."""
    predecessor_addr = _cfg_node_addr_8616(predecessor)
    if not isinstance(predecessor_addr, int):
        return None
    try:
        block = cast(Any, project).factory.block(predecessor_addr, opt_level=0)
    except Exception:
        return None
    predecessor_insns = tuple(
        _dynamic_callsite_getattr_8616(
            _dynamic_callsite_getattr_8616(block, "capstone", None),
            "insns",
            (),
        )
        or ()
    )
    predecessor_insns = tuple(
        insn
        for insn in iter(predecessor_insns)
        if (address := _instruction_address_8616(insn)) is not None
        and (predecessor_addr >= sink_addr or address < sink_addr)
    )
    if debug:
        log.warning(
            "[callsite-predecessor-stack] block=%#x insns=%r",
            predecessor_addr,
            tuple(
                (_instruction_address_8616(insn), _mnemonic(insn), _instruction_op_str_8616(insn))
                for insn in iter(predecessor_insns)
            ),
        )
    while predecessor_insns and _mnemonic(predecessor_insns[-1]).startswith("j"):
        predecessor_insns = predecessor_insns[:-1]
    register_trace = (
        CallsiteRegisterJoinTrace8616(
            predecessor_addr=predecessor_addr,
            register=join_register,
            source=_register_source_from_context_8616(
                predecessor_insns,
                len(predecessor_insns),
                join_register,
            ),
        )
        if join_register is not None
        else None
    )
    argument_scan_end = len(predecessor_insns)
    while argument_scan_end > 0 and _transparent_between_push_args_8616(
        predecessor_insns[argument_scan_end - 1]
    ):
        argument_scan_end -= 1
    widths = _collect_push_args_before_call(function, predecessor_insns, argument_scan_end)
    sources = _collect_push_arg_sources_before_call(function, predecessor_insns, argument_scan_end)
    addresses = _collect_push_arg_instruction_addrs_before_call(
        function,
        predecessor_insns,
        argument_scan_end,
    )
    return _PredecessorTraces8616(
        push_trace=CallsitePushTrace8616(
            widths,
            sources,
            addresses,
            predecessor_addr=predecessor_addr,
        ),
        register_trace=register_trace,
    )


@cython.ccall
def _callsite_sink_predecessors_8616(
    graph: _DirectedGraphSurface8616, callsite_addr: cython.longlong
) -> tuple[int, tuple[object, ...]] | None:
    """Resolve the callsite sink block and its direct CFG predecessors."""
    sink: object
    sink = _cfg_node_for_instruction_8616(graph, callsite_addr)
    if sink is None:
        return None
    sink_addr = _cfg_node_addr_8616(sink)
    if not isinstance(sink_addr, int):
        return None
    try:
        predecessors = tuple(graph.predecessors(sink))
    except Exception:
        return None
    return sink_addr, predecessors


def _predecessor_stack_merge_8616(
    function: object,
    callsite_addr: cython.longlong,
    *,
    join_register: str | None = None,
    join_push_addr: int | None = None,
) -> CallsitePredecessorStackMerge8616 | None:
    """Collect and merge physical pushes from every direct predecessor block."""
    collected: object
    graph_value: object
    project: object
    resolved: object
    predecessor: object
    graph_value = _dynamic_callsite_getattr_8616(function, "graph", None)
    project = _dynamic_callsite_getattr_8616(function, "project", None)
    if graph_value is None or project is None:
        return None
    graph = cast(_DirectedGraphSurface8616, graph_value)
    resolved = _callsite_sink_predecessors_8616(graph, callsite_addr)
    if resolved is None:
        return None
    sink_addr, predecessors = resolved
    debug = bool(os.environ.get("INERTIA_DEBUG_CALLSITE_SUMMARY"))
    if debug:
        log.warning(
            "[callsite-predecessor-stack] callsite=%#x sink=%r predecessors=%r",
            callsite_addr,
            sink_addr,
            tuple(_cfg_node_addr_8616(node) for node in iter(predecessors)),
        )
    if not predecessors:
        return None
    traces: list[CallsitePushTrace8616] = []
    register_traces: list[CallsiteRegisterJoinTrace8616] = []
    for predecessor in predecessors:
        collected = _predecessor_traces_8616(
            function, project, predecessor, sink_addr, join_register, debug
        )
        if collected is None:
            return None
        traces.append(collected.push_trace)
        if collected.register_trace is not None:
            register_traces.append(collected.register_trace)
    register_join = (
        merge_callsite_register_join_traces_8616(
            tuple(register_traces),
            push_instruction_addr=join_push_addr,
        )
        if register_traces and isinstance(join_push_addr, int)
        else None
    )
    merged = merge_callsite_predecessor_stack_traces_8616(
        tuple(traces),
        register_join=register_join,
    )
    if debug:
        log.warning(
            "[callsite-predecessor-stack] callsite=%#x traces=%r merged=%r",
            callsite_addr,
            tuple(traces),
            merged,
        )
    return merged


@cython.ccall
def _trim_push_args_to_stack_cleanup(arg_widths: tuple[int, ...], cleanup: int | None) -> tuple[int, ...]:
    width: object
    if not isinstance(cleanup, int) or cleanup <= 0 or not arg_widths:
        return arg_widths
    total = 0
    kept: list[cython.longlong] = []
    for width in reversed(arg_widths):
        if total + width > cleanup:
            break
        kept.append(width)
        total += width
        if total == cleanup:
            return tuple(reversed(kept))
    return arg_widths


@cython.ccall
def _trim_push_arg_sources_to_stack_cleanup(
    arg_widths: tuple[int, ...],
    arg_sources: tuple[_CallsiteTuple8616 | None, ...],
    cleanup: int | None,
) -> tuple[_CallsiteTuple8616 | None, ...]:
    source: object
    width: object
    if not isinstance(cleanup, int) or cleanup <= 0 or not arg_widths or not arg_sources:
        return arg_sources
    if operator.ne(len(arg_widths), len(arg_sources)):
        return arg_sources
    total = 0
    kept: list[_CallsiteTuple8616 | None] = []
    for width, source in reversed(tuple(zip(arg_widths, arg_sources, strict=False))):
        if total + width > cleanup:
            break
        kept.append(source)
        total += width
        if total == cleanup:
            return tuple(reversed(kept))
    return arg_sources


@cython.ccall
def _trim_push_arg_instruction_addrs_to_stack_cleanup(
    arg_widths: tuple[int, ...],
    instruction_addrs: tuple[int, ...],
    cleanup: int | None,
) -> tuple[int, ...]:
    """Trim physical push addresses with the same ABI cleanup proof as sources."""
    address: object
    width: object
    if not isinstance(cleanup, int) or cleanup <= 0 or not arg_widths or not instruction_addrs:
        return instruction_addrs
    if operator.ne(len(arg_widths), len(instruction_addrs)):
        return instruction_addrs
    total = 0
    kept: list[cython.longlong] = []
    for width, address in reversed(tuple(zip(arg_widths, instruction_addrs, strict=True))):
        if total + width > cleanup:
            break
        kept.append(address)
        total += width
        if total == cleanup:
            return tuple(reversed(kept))
    return instruction_addrs


def _push_arg_source_known_count_8616(arg_sources: tuple[_CallsiteTuple8616 | None, ...]) -> cython.longlong:
    return sum(1 for source in iter(arg_sources) if source is not None)


def _push_arg_sources_have_unknown_8616(arg_sources: tuple[_CallsiteTuple8616 | None, ...]) -> cython.bint:
    return any(source is None for source in iter(arg_sources))


@cython.ccall
def _stack_cleanup_after_call(
    function: object,
    insns: tuple[object, ...],
    idx: cython.longlong,
    callsite_addr: cython.longlong,
) -> CallsiteStackCleanupEvidence8616 | None:
    """Recover an exact positive caller-side ``ADD SP, imm`` cleanup."""
    follow_insns = _follow_insns_after_call_8616(function, insns, idx, callsite_addr, limit=1)
    if not follow_insns:
        return None
    insn = follow_insns[0]
    if _mnemonic(insn) != "add":
        return None
    operands = _instruction_operands(insn)
    if len(operands) != 2:
        return None
    if not _operand_is_reg(insn, operands[0], {"sp", "esp"}):
        return None
    amount = _operand_imm_value(operands[1])
    instruction_addr = _instruction_address_8616(insn)
    if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0:
        return None
    if not isinstance(instruction_addr, int) or isinstance(instruction_addr, bool):
        return None
    return CallsiteStackCleanupEvidence8616(
        amount=amount,
        instruction_addr=instruction_addr,
    )


def _instruction_reads_return_reg(insn: object, reg_names: Collection[str]) -> cython.bint:
    """Return whether Capstone proves that an instruction reads a carrier."""
    capstone_insn = _capstone_insn(insn)
    try:
        read_ids, _written_ids = capstone_insn.regs_access()
        return any(capstone_insn.reg_name(reg_id).lower() in reg_names for reg_id in iter(read_ids))
    except Exception:
        # Dynamic Capstone boundary: reduced test doubles may not expose regs_access().
        pass
    operands = _instruction_operands(insn)
    if not operands:
        return False
    return any(_operand_is_reg(insn, operand, reg_names) for operand in iter(operands))


@cython.ccall
def _instruction_writes_return_reg(insn: object, reg_names: Collection[str]) -> cython.bint:
    operands = _instruction_operands(insn)
    if not operands:
        return False
    mnemonic = _mnemonic(insn)
    if mnemonic in {"cmp", "test", "push", "pushw", "pushd"}:
        return False
    return _operand_is_reg(insn, operands[0], reg_names)


@cython.ccall
def _wide_return_condition_use_8616(follow_insns: tuple[object, ...] | list[object], index: cython.longlong) -> cython.bint:
    """Recognize a guarded DX-high then AX-low comparison of one wide return value."""

    if index < 0 or index >= len(follow_insns):
        return False
    high_compare = follow_insns[index]
    if _mnemonic(high_compare) not in {"cmp", "test"}:
        return False
    if not _instruction_reads_return_reg(high_compare, {"dx", "dh", "dl"}):
        return False
    return _wide_low_compare_with_branch_8616(follow_insns, index)


@cython.ccall
def _wide_low_compare_with_branch_8616(
    follow_insns: tuple[object, ...] | list[object], index: cython.longlong
) -> cython.bint:
    """Scan forward for a guarded AX-low compare after the DX-high compare."""
    candidate: object
    saw_conditional_branch = False
    for candidate in follow_insns[index + 1 : index + 9]:
        mnemonic = _mnemonic(candidate)
        if is_x86_16_call_mnemonic_8616(mnemonic) or mnemonic in {"ret", "retf", "retw", "iret"}:
            return False
        if _instruction_writes_return_reg(candidate, {"ax", "al", "ah", "dx", "dh", "dl"}):
            return False
        if mnemonic in {"cmp", "test"}:
            if _instruction_reads_return_reg(candidate, {"ax", "al", "ah"}):
                return saw_conditional_branch
            if _instruction_reads_return_reg(candidate, {"dx", "dh", "dl"}):
                return False
            continue
        if mnemonic.startswith("j"):
            if mnemonic not in {"jmp", "jmpw", "ljmp"}:
                saw_conditional_branch = True
            continue
        if mnemonic == "nop":
            continue
        return False
    return False


@cython.ccall
def _transparent_return_epilogue_insn_8616(insn: object) -> cython.bint:
    """Return whether one instruction between a call and its reader leaves AX alone.

    The frame instructions and the jumps keep the return carrier by their
    decoding; any other instruction keeps it only when its decoded register
    effects prove that it touches no AX bit.
    """
    mnemonic = _mnemonic(insn)
    operands = _instruction_operands(insn)
    if mnemonic == "add" and len(operands) == 2 and _operand_is_reg(insn, operands[0], {"sp", "esp"}):
        return True
    if (
        mnemonic == "mov"
        and len(operands) == 2
        and _operand_is_reg(insn, operands[0], {"sp", "esp"})
        and _operand_is_reg(insn, operands[1], {"bp", "ebp"})
    ):
        return True
    if mnemonic == "pop" and len(operands) == 1:
        return True
    if mnemonic.startswith("j"):
        return True
    return bool(decoded_instruction_leaves_register_untouched_8616(insn, "ax"))


@cython.ccall
def _conditional_branch_mnemonic_8616(mnemonic: object) -> cython.bint:
    """Return whether one decoder mnemonic branches on a condition.

    Such an instruction has two continuations; a scan that follows one of them
    observes one possible path only. Dynamic boundary: third-party Capstone
    instruction wrappers expose the mnemonic without a static type.
    """
    if not isinstance(mnemonic, str):
        return False
    return mnemonic.startswith("loop") or (
        mnemonic.startswith("j") and mnemonic not in {"jmp", "jmpw", "ljmp"}
    )


@cython.ccall
def _jump_mnemonic_8616(mnemonic: object) -> cython.bint:
    """Return whether one decoder mnemonic is a jump, conditional or not."""
    return isinstance(mnemonic, str) and (
        mnemonic in {"jmp", "jmpw", "ljmp"} or _conditional_branch_mnemonic_8616(mnemonic)
    )


@cython.ccall
def _tail_position_8616(follow_insns: object, index: int) -> cython.bint:
    """Return whether the scanned window reaches an instruction with no conditional branch before it."""
    candidate: object
    for examined, candidate in enumerate(cast(Iterable[object], follow_insns)):
        if examined >= index:
            break
        if _conditional_branch_mnemonic_8616(_mnemonic(candidate)):
            return False
    return True


@cython.ccall
def _direct_jump_target_8616(insn: object) -> int | None:
    mnemonic = _mnemonic(insn)
    if mnemonic not in {"jmp", "jmpw", "ljmp"}:
        return None
    operands = _instruction_operands(insn)
    if len(operands) != 1:
        return None
    return _operand_imm_value(operands[0])


@cython.ccall
def _extend_follow_insns_through_direct_jumps_8616(
    function: object, follow_insns: list[object], *, limit: cython.longlong = 16
) -> list[object]:
    """Append bounded direct-jump target instructions for return-use scans.

    Dynamic boundary: angr project/block objects expose Capstone instruction wrappers.
    """
    project: object

    project = _dynamic_callsite_getattr_8616(function, "project", None)
    if project is None:
        return follow_insns
    expanded = list(follow_insns)
    decoded_targets: set[cython.longlong] = set()
    idx = 0
    while idx < len(expanded) and idx < limit:
        target = _direct_jump_target_8616(expanded[idx])
        idx += 1
        if not isinstance(target, int) or target in decoded_targets:
            continue
        decoded_targets.add(target)
        try:
            target_insns = tuple(
                decoded_block_instructions_8616(project, target, opt_level=0)
            )
        except Exception as ex:
            log.debug("return-use jump target decode failed target=%#x: %s", target, ex)
            continue
        if not target_insns:
            continue
        existing_addrs = {_instruction_address_8616(insn) for insn in iter(expanded)}
        insert = [insn for insn in iter(target_insns) if _instruction_address_8616(insn) not in existing_addrs]
        if not insert:
            continue
        expanded[idx:idx] = insert[:limit]
        if len(expanded) > limit * 2:
            del expanded[limit * 2 :]
    return expanded[:limit]


@cython.ccall
def _operand_mem_base_disp(insn: object, operand: object) -> tuple[str | None, int | None]:
    mem: object
    mem = _operand_mem_value_8616(operand)
    if mem is None:
        return None, None
    base = _dynamic_callsite_getattr_8616(mem, "base", None)
    disp = _dynamic_callsite_getattr_8616(mem, "disp", None)
    if not isinstance(base, int):
        return None, disp if isinstance(disp, int) else None
    capstone_insn = _capstone_insn(insn)
    try:
        name = capstone_insn.reg_name(base)
    except (AttributeError, Exception) as ex:
        log.debug("capstone mem base lookup failed reg=%r: %s", base, ex)
        name = None
    return (name.lower() if isinstance(name, str) and name else None), disp if isinstance(disp, int) else None


@cython.ccall
def _return_store_after_call(
    function: object,
    insns: tuple[object, ...],
    idx: cython.longlong,
    callsite_addr: cython.longlong,
) -> tuple[str, int, int, int | None] | None:
    """Recover a direct stack/global store of AX/AL/AH immediately after a call."""
    base: object
    insn: object
    insn_idx: object

    follow_insns = _follow_insns_after_call_8616(function, insns, idx, callsite_addr, limit=3)
    for insn_idx, insn in enumerate(follow_insns[:3]):
        mnemonic = _mnemonic(insn)
        operands = _instruction_operands(insn)
        if mnemonic == "add" and len(operands) == 2 and _operand_is_reg(insn, operands[0], {"sp", "esp"}):
            continue
        if is_x86_16_call_mnemonic_8616(mnemonic):
            break
        if mnemonic != "mov" or len(operands) != 2:
            continue
        if _operand_is_reg(insn, operands[1], {"al", "ah"}):
            width = 1
        elif _operand_is_reg(insn, operands[1], {"ax"}):
            width = 2
        else:
            continue
        base, disp = _operand_mem_base_disp(insn, operands[0])
        store_ins_addr = _instruction_address_8616(insn)
        if base == "bp" and isinstance(disp, int):
            return "bp", disp, width, store_ins_addr
        if base is None and isinstance(disp, int):
            if width == 2 and _global_dx_high_store_follows_8616(tuple(follow_insns), insn_idx, disp):
                return "global", disp, 4, store_ins_addr
            return "global", disp, width, store_ins_addr
    return None


@cython.ccall
def _global_dx_high_store_follows_8616(follow_insns: tuple[object, ...], low_idx: cython.longlong, low_disp: cython.longlong) -> cython.bint:
    """Return whether a direct global AX store is paired with a following DX high-word store."""
    base: object
    insn: object

    for insn in follow_insns[low_idx + 1 : low_idx + 3]:
        mnemonic = _mnemonic(insn)
        operands = _instruction_operands(insn)
        if mnemonic == "add" and len(operands) == 2 and _operand_is_reg(insn, operands[0], {"sp", "esp"}):
            continue
        if is_x86_16_call_mnemonic_8616(mnemonic):
            return False
        if mnemonic != "mov" or len(operands) != 2:
            return False
        if not _operand_is_reg(insn, operands[1], {"dx"}):
            return False
        base, disp = _operand_mem_base_disp(insn, operands[0])
        return base is None and isinstance(disp, int) and operator.eq(((low_disp + 2) & 0xFFFF), (disp & 0xFFFF))
    return False


def _return_value_divide_witness_8616(insns: tuple[object, ...]) -> int | None:
    """Return the exact CWD/CDQ witness for a bounded return-value divide use."""
    index: object
    insn: object
    for index, insn in enumerate(insns[:8]):
        mnemonic = _mnemonic(insn)
        if mnemonic in {"cwd", "cdq"}:
            if any(
                _mnemonic(candidate) in {"div", "idiv"}
                for candidate in iter(insns[index + 1 : index + 3])
            ):
                address = _instruction_address_8616(insn)
                return address if isinstance(address, int) else None
            return None
        if _instruction_writes_return_reg(insn, {"ax", "al", "ah"}):
            return None
        if is_x86_16_call_mnemonic_8616(mnemonic) or mnemonic.startswith(("j", "loop")) or mnemonic in {
            "int",
            "into",
            "iret",
            "ret",
            "retf",
            "retw",
        }:
            return None
    return None


@cython.ccall
def _return_value_feeds_divide_8616(insns: tuple[object, ...]) -> cython.bint:
    """Recognize a bounded AX-to-CWD-to-DIV value-use chain."""
    return _return_value_divide_witness_8616(insns) is not None


@cython.ccall
def _caller_has_explicit_void_return_8616(function: object) -> cython.bint:
    """Accept only strong upstream provenance as a void-result override."""
    source: object
    prototype = _dynamic_callsite_getattr_8616(function, "prototype", None)
    return_type = _dynamic_callsite_getattr_8616(prototype, "returnty", None)
    if not isinstance(return_type, SimTypeBottom) or return_type.label != "void":
        return False
    source = _dynamic_callsite_getattr_8616(function, "prototype_source", None)
    if source is None:
        return True
    return isinstance(source, PrototypeSource) and source >= PrototypeSource.SIGNATURES


def _return_use_after_call(
    function: object,
    insns: tuple[object, ...],
    idx: cython.longlong,
    callsite_addr: cython.longlong,
) -> tuple[str | None, bool | None, CallsiteReturnUseKind8616 | None]:
    """Classify the first bounded AX-family use after a call."""
    verdict: object
    follow_index: object
    insn: object

    caller_returns_explicit_void = _caller_has_explicit_void_return_8616(function)
    follow_insns = _follow_insns_after_call_8616(function, insns, idx, callsite_addr, limit=8)
    if any(_wide_return_condition_use_8616(follow_insns, follow_index) for follow_index in range(len(follow_insns))):
        return "ax", True, CallsiteReturnUseKind8616.CONDITION
    follow_insns = _extend_follow_insns_through_direct_jumps_8616(function, follow_insns, limit=16)
    bounded_follow_insns = follow_insns[:16]
    if _return_shape_after_call(function, insns, idx, callsite_addr) is CallsiteReturnShape8616.DX_AX:
        return "ax", True, CallsiteReturnUseKind8616.VALUE
    if _return_value_feeds_divide_8616(tuple(bounded_follow_insns)):
        return "ax", True, CallsiteReturnUseKind8616.VALUE
    for follow_index, insn in enumerate(bounded_follow_insns):
        verdict = _return_use_insn_verdict_8616(
            insn, bounded_follow_insns, follow_index, caller_returns_explicit_void
        )
        if verdict is not None:
            return verdict
    return None, False, None


@cython.ccall
def _return_use_insn_verdict_8616(
    insn: object,
    bounded_follow_insns: list[object],
    follow_index: cython.longlong,
    caller_returns_explicit_void: cython.bint,
) -> tuple[str | None, bool | None, CallsiteReturnUseKind8616 | None] | None:
    """Classify one post-call instruction, or None to keep scanning.

    The caller's return instruction proves a pass-through of the callee's value
    only in tail position: a return that the window reaches past a conditional
    branch is one continuation of that branch and proves nothing.
    """
    operands = _instruction_operands(insn)
    mnemonic = _mnemonic(insn)
    if mnemonic == "add" and len(operands) == 2 and _operand_is_reg(insn, operands[0], {"sp", "esp"}):
        return None
    if _wide_return_condition_use_8616(bounded_follow_insns, follow_index):
        return "ax", True, CallsiteReturnUseKind8616.CONDITION
    if decoded_byte_return_extension_8616(insn) is not None:
        return None
    reads_return = _instruction_reads_return_reg(insn, {"ax", "al", "ah"})
    writes_return = _instruction_writes_return_reg(insn, {"ax", "al", "ah"})
    self_clearing_write = decoded_instruction_self_clears_register_8616(insn, "ax")
    if not self_clearing_write and reads_return and writes_return and mnemonic in {
        "adc", "add", "and", "dec", "inc", "neg", "not", "or", "rcl", "rcr", "rol", "ror", "sar", "sbb", "shl", "shr", "sub", "xor"
    }:
        next_mnemonic = _mnemonic(bounded_follow_insns[follow_index + 1]) if follow_index + 1 < len(bounded_follow_insns) else ""
        use_kind = CallsiteReturnUseKind8616.CONDITION if next_mnemonic.startswith("j") and next_mnemonic != "jmp" else CallsiteReturnUseKind8616.VALUE
        return "ax", True, use_kind
    if mnemonic not in {"cmp", "test"} and writes_return:
        return "ax", False, CallsiteReturnUseKind8616.CLOBBERED
    if reads_return:
        return (
            "ax",
            True,
            CallsiteReturnUseKind8616.CONDITION if mnemonic in {"cmp", "test"} else CallsiteReturnUseKind8616.VALUE,
        )
    if mnemonic in {"ret", "retf", "retw", "iret"}:
        if caller_returns_explicit_void or not _tail_position_8616(bounded_follow_insns, follow_index):
            return None, False, None
        return "ax", True, CallsiteReturnUseKind8616.FUNCTION_RETURN
    if _transparent_return_epilogue_insn_8616(insn):
        return None
    return None, False, None


@cython.ccall
def _linear_call_target_8616(insn: object) -> int | DecodedFarCallTarget8616 | None:
    """Return a near target or exact 20-bit immediate far-call target."""
    target: object
    if not is_x86_16_call_mnemonic_8616(_mnemonic(insn)):
        return None
    operands = _instruction_operands(insn)
    if len(operands) == 1:
        return _operand_imm_value(operands[0])
    if len(operands) != 2:
        return None
    try:
        opcode_id = _capstone_insn(insn).id
    except AttributeError:
        return None
    if opcode_id != X86_INS_LCALL:
        return None
    target = far_linear_target_8616(
        _operand_imm_value(operands[0]),
        _operand_imm_value(operands[1]),
    )
    return None if target is None else DecodedFarCallTarget8616(target)


@dataclasses.dataclass()
class _LinearReturnUseContinuation8616:
    """One pending continuation of a linear return-use scan.

    ``conditional`` records that a conditional branch is already on the path.
    ``byte_extension`` is the accumulator extension seen on that path so far.
    """

    index: int
    conditional: cython.bint
    byte_extension: ByteReturnExtensionKind8616 | None = None
    byte_extension_instruction_addr: int | None = None


@cython.dataclasses.dataclass()
class _LinearReturnUseScan8616:
    """Bounded forward scan state for one caller return-use observation.

    Every continuation starts with the return register still holding the
    callee's value: an instruction that overwrites it ends its path. The paths
    of one scan are joined; a read on any of them is a use.
    """

    insns: tuple[object, ...]
    caller_addr: cython.longlong
    callsite_addr: cython.longlong
    addr_to_index: dict[int, int]
    pending: list[_LinearReturnUseContinuation8616]
    visited: set[tuple[int, bool]] = field(default_factory=set)
    examined: int = 0
    conditional: cython.bint = False
    byte_extension: ByteReturnExtensionKind8616 | None = None
    byte_extension_instruction_addr: int | None = None
    unused: CallerReturnUseFact8616 | None = None
    unknown: CallerReturnUseFact8616 | None = None

    @cython.ccall
    def _continuation(
        self, index: int, conditional: cython.bint = False
    ) -> _LinearReturnUseContinuation8616:
        """Build the continuation that leaves the current instruction with the extension seen so far."""
        return _LinearReturnUseContinuation8616(
            index,
            conditional,
            self.byte_extension,
            self.byte_extension_instruction_addr,
        )

    @cython.ccall
    def _fact(
        self,
        verdict: CallerReturnUseVerdict8616,
        kind: CallsiteReturnUseKind8616 | None,
        witness_addr: int | None,
        *,
        byte_extension: ByteReturnExtensionKind8616 | None = None,
        byte_extension_instruction_addr: int | None = None,
        observed_value_view: AxValueView8616 | None = None,
    ) -> CallerReturnUseFact8616:
        return CallerReturnUseFact8616(
            self.caller_addr,
            self.callsite_addr,
            verdict,
            kind,
            witness_addr,
            byte_extension=byte_extension,
            byte_extension_instruction_addr=byte_extension_instruction_addr,
            observed_value_view=observed_value_view,
        )

    @cython.ccall
    def _byte_extension_step(
        self, insn: object, index: cython.longlong, witness_addr: int | None
    ) -> tuple[cython.bint, CallerReturnUseFact8616 | None]:
        current_extension: object
        current_extension = decoded_byte_return_extension_8616(insn)
        if current_extension is None:
            return False, None
        if self.byte_extension is not None and current_extension is not self.byte_extension:
            return True, self._fact(
                CallerReturnUseVerdict8616.UNKNOWN, None, witness_addr
            )
        self.byte_extension = current_extension
        self.byte_extension_instruction_addr = witness_addr
        self.pending.append(self._continuation(index + 1, self.conditional))
        return True, None

    @cython.ccall
    def _step(self, index: cython.longlong) -> CallerReturnUseFact8616 | None:
        """Classify one scanned instruction; None keeps the scan running."""
        insn = self.insns[index]
        operands = _instruction_operands(insn)
        mnemonic = _mnemonic(insn)
        instruction_addr = _instruction_address_8616(insn)
        witness_addr = instruction_addr if isinstance(instruction_addr, int) else None
        if mnemonic == "add" and len(operands) == 2 and _operand_is_reg(insn, operands[0], {"sp", "esp"}):
            self.pending.append(self._continuation(index + 1))
            return None
        if (
            mnemonic == "mov"
            and len(operands) == 2
            and _operand_is_reg(insn, operands[0], {"es"})
            and _operand_is_reg(insn, operands[1], {"dx"})
        ):
            # DX may carry the far segment; this exact copy preserves AX.
            self.pending.append(self._continuation(index + 1))
            return None
        if _wide_return_condition_use_8616(self.insns, index):
            return self._fact(
                CallerReturnUseVerdict8616.USED,
                CallsiteReturnUseKind8616.CONDITION,
                witness_addr,
                observed_value_view=decoded_ax_read_view_8616(insn),
            )
        extension_consumed, extension_fact = self._byte_extension_step(
            insn, index, witness_addr
        )
        if extension_consumed:
            return extension_fact
        return_registers = {"ax", "al", "ah"}
        self_clearing_write = decoded_instruction_self_clears_register_8616(insn, "ax")
        if not self_clearing_write and _instruction_reads_return_reg(insn, return_registers):
            kind = CallsiteReturnUseKind8616.CONDITION if mnemonic in {"cmp", "test"} else CallsiteReturnUseKind8616.VALUE
            return self._fact(
                CallerReturnUseVerdict8616.USED,
                kind,
                witness_addr,
                byte_extension=self.byte_extension,
                byte_extension_instruction_addr=self.byte_extension_instruction_addr,
                observed_value_view=decoded_ax_read_view_8616(insn),
            )
        if mnemonic not in {"cmp", "test"} and _instruction_writes_return_reg(insn, return_registers):
            return self._fact(
                CallerReturnUseVerdict8616.UNUSED,
                CallsiteReturnUseKind8616.CLOBBERED,
                witness_addr,
            )
        if mnemonic in {"ret", "retf", "retw", "iret"}:
            return self._fact(
                CallerReturnUseVerdict8616.USED,
                CallsiteReturnUseKind8616.FUNCTION_RETURN,
                witness_addr,
            )
        if _jump_mnemonic_8616(mnemonic):
            return self._transfer_step(insn, index, witness_addr)
        if _transparent_return_epilogue_insn_8616(insn):
            self.pending.append(self._continuation(index + 1))
            return None
        return self._fact(CallerReturnUseVerdict8616.UNUSED, None, witness_addr)

    @cython.ccall
    def _jump_step(
        self, insn: object, witness_addr: int | None
    ) -> CallerReturnUseFact8616 | None:
        target_index: object
        target = _direct_jump_target_8616(insn)
        target_index = self.addr_to_index.get(target) if isinstance(target, int) else None
        if target_index is None:
            return self._fact(
                CallerReturnUseVerdict8616.UNKNOWN, None, witness_addr
            )
        self.pending.append(self._continuation(target_index))
        return None

    @cython.ccall
    def _transfer_step(
        self, insn: object, index: int, witness_addr: int | None
    ) -> CallerReturnUseFact8616 | None:
        """Continue past one jump: an unconditional jump has one successor, a conditional one two."""
        if _mnemonic(insn) in {"jmp", "jmpw", "ljmp"}:
            return self._jump_step(insn, witness_addr)
        return self._branch_step(insn, index, witness_addr)

    @cython.ccall
    def _branch_step(
        self, insn: object, index: int, witness_addr: int | None
    ) -> CallerReturnUseFact8616 | None:
        """Continue on both continuations of one conditional branch.

        Neither continuation alone stands for the branch: the fallthrough and
        the direct target are both scanned as conditional paths. A target the
        decoded range does not hold leaves it: that path proves nothing.
        """
        operands = _instruction_operands(insn)
        target = _operand_imm_value(operands[0]) if len(operands) == 1 else None
        target_index = self.addr_to_index.get(target) if isinstance(target, int) else None
        if target_index is not None:
            # The fallthrough leaves last and is scanned first: a path is
            # followed in address order until it closes.
            self.pending.append(self._continuation(target_index, True))
        self.pending.append(self._continuation(index + 1, True))
        if target_index is None:
            return self._fact(
                CallerReturnUseVerdict8616.UNKNOWN, None, witness_addr
            )
        return None

    @cython.ccall
    def _outcome(
        self, continuation: _LinearReturnUseContinuation8616
    ) -> CallerReturnUseFact8616 | None:
        """Classify the instruction of one continuation on its own path state.

        None keeps the path running, or drops a continuation already scanned
        with the same path kind. A continuation that leaves the decoded range
        closes its path as UNKNOWN.
        """
        index: int = continuation.index
        if index < 0 or index >= len(self.insns):
            return self._fact(CallerReturnUseVerdict8616.UNKNOWN, None, None)
        if (index, continuation.conditional) in self.visited:
            return None
        self.visited.add((index, continuation.conditional))
        self.examined += 1
        self.conditional = continuation.conditional
        self.byte_extension = continuation.byte_extension
        self.byte_extension_instruction_addr = continuation.byte_extension_instruction_addr
        return self._step(index)

    @cython.ccall
    def _retain(self, fact: CallerReturnUseFact8616) -> None:
        """Keep the first closed path of each non-use outcome for the final verdict."""
        if fact.verdict is CallerReturnUseVerdict8616.UNUSED:
            if self.unused is None:
                self.unused = fact
        elif self.unknown is None:
            self.unknown = fact

    @cython.ccall
    def run(self) -> CallerReturnUseFact8616:
        """Join the explored continuations of one call.

        A read of the return register on any continuation is a use. UNUSED
        needs every continuation closed by a clobber, a nested call or an
        escape. Otherwise the first continuation that proved nothing names
        the verdict: it keeps its own witness, or none when it left the
        decoded range or met the budget.
        """
        fact: CallerReturnUseFact8616 | None
        while self.pending and self.examined < 24:
            fact = self._outcome(self.pending.pop())
            if fact is not None:
                if fact.verdict is CallerReturnUseVerdict8616.USED:
                    return fact
                self._retain(fact)
        if self.pending and self.unknown is None:
            self.unknown = self._fact(CallerReturnUseVerdict8616.UNKNOWN, None, None)
        if self.unknown is not None:
            return self.unknown
        if self.unused is not None:
            return self.unused
        return self._fact(CallerReturnUseVerdict8616.UNKNOWN, None, None)


@cython.ccall
def _linear_return_use_after_call_8616(
    insns: tuple[object, ...],
    call_idx: cython.longlong,
    caller_addr: cython.longlong,
    callsite_addr: cython.longlong,
) -> CallerReturnUseFact8616:
    """Retain one exact AX-use observation after a direct machine call."""
    divide_witness: object
    if call_idx < 0 or call_idx >= len(insns):
        return CallerReturnUseFact8616(
            caller_addr,
            callsite_addr,
            CallerReturnUseVerdict8616.UNKNOWN,
            None,
            None,
        )
    addr_to_index = {
        int(addr): index
        for index, insn in builtins.iter(enumerate(insns))
        if isinstance((addr := _instruction_address_8616(insn)), int)
    }
    divide_witness = _return_value_divide_witness_8616(
        insns[call_idx + 1 : call_idx + 9]
    )
    if divide_witness is not None:
        return CallerReturnUseFact8616(
            caller_addr,
            callsite_addr,
            CallerReturnUseVerdict8616.USED,
            CallsiteReturnUseKind8616.VALUE,
            divide_witness,
        )
    return _LinearReturnUseScan8616(
        insns=insns,
        caller_addr=caller_addr,
        callsite_addr=callsite_addr,
        addr_to_index=addr_to_index,
        pending=[_LinearReturnUseContinuation8616(call_idx + 1, False)],
    ).run()


@contextlib.contextmanager
def caller_return_use_program_scope_8616(
    project: object,
    function_ranges: tuple[tuple[int, int], ...],
) -> Generator[None]:
    """Decode one exact caller corpus for repeated semantic target queries."""
    evidence = build_caller_return_use_program_evidence_8616(
        project,
        function_ranges,
        direct_target_resolver=_linear_call_target_8616,
        instruction_address_resolver=_instruction_address_8616,
    )
    with use_caller_return_use_program_evidence_8616(evidence):
        yield


@cython.dataclasses.dataclass()
class _CallerReturnUseResolver8616:
    """Cached resolver for direct and transitive caller return-use verdicts."""

    direct_callsite_index: DecodedDirectCallsiteIndex8616
    callsite_cache: dict[int, dict[int, CallerReturnUseFact8616]] = field(
        default_factory=dict
    )
    transitive_cache: dict[int, CallerReturnUseVerdict8616] = field(
        default_factory=dict
    )

    @cython.ccall
    @cython.locals(cached=object, callsite=object)
    def callsites_for_target(
        self, candidate_target: cython.longlong
    ) -> dict[int, CallerReturnUseFact8616]:
        """Return decoded direct-call use facts keyed by callsite address."""
        normalized_target = self.direct_callsite_index.target_identity(candidate_target)
        cached = self.callsite_cache.get(normalized_target)
        if cached is not None:
            return cached
        facts: dict[cython.longlong, CallerReturnUseFact8616] = {}
        for callsite in self.direct_callsite_index.for_target(normalized_target):
            facts[callsite.callsite_addr] = _linear_return_use_after_call_8616(
                callsite.instructions,
                callsite.instruction_index,
                callsite.caller_start,
                callsite.callsite_addr,
            )
        self.callsite_cache[normalized_target] = facts
        return facts

    @cython.locals(cached=object, fact=object)
    def return_observed_transitively(
        self,
        candidate_target: cython.longlong,
        active_targets: frozenset[int],
    ) -> CallerReturnUseVerdict8616:
        """Resolve terminal return pass-throughs only through independent callers."""
        normalized_target = self.direct_callsite_index.target_identity(candidate_target)
        cached = self.transitive_cache.get(normalized_target)
        if cached is not None:
            return cached
        if normalized_target in active_targets:
            return CallerReturnUseVerdict8616.UNKNOWN
        facts = self.callsites_for_target(candidate_target)
        if not facts:
            self.transitive_cache[normalized_target] = CallerReturnUseVerdict8616.UNKNOWN
            return CallerReturnUseVerdict8616.UNKNOWN
        resolutions: list[CallerReturnUseVerdict8616] = []
        next_active = active_targets | {normalized_target}
        for fact in facts.values():
            if fact.kind is CallsiteReturnUseKind8616.FUNCTION_RETURN:
                # A recursive tail pass-through cannot observe its own return.
                # Ignore that cycle when independent callers provide evidence;
                # a recursion-only function still resolves to unknown below.
                if self.direct_callsite_index.target_identity(fact.caller_addr) in next_active:
                    continue
                resolutions.append(
                    self.return_observed_transitively(fact.caller_addr, next_active)
                )
            else:
                resolutions.append(fact.verdict)
        if CallerReturnUseVerdict8616.USED in resolutions:
            result = CallerReturnUseVerdict8616.USED
        elif resolutions and all(
            resolution is CallerReturnUseVerdict8616.UNUSED
            for resolution in iter(resolutions)
        ):
            result = CallerReturnUseVerdict8616.UNUSED
        else:
            result = CallerReturnUseVerdict8616.UNKNOWN
        self.transitive_cache[normalized_target] = result
        return result


@cython.locals(fact=object)
def collect_caller_return_use_evidence_8616(
    project: object,
    target_addr: cython.longlong,
    function_ranges: tuple[tuple[int, int], ...],
    *,
    target_aliases: tuple[int, ...] = (),
) -> CallerReturnUseEvidence8616:
    """Collect binary caller-use facts from independently proven function ranges.

    Proven target aliases form one call-target census and identify recursive
    terminal pass-throughs whose caller entry differs from the direct target.
    """
    program: CallerReturnUseProgramEvidence8616 | None = current_caller_return_use_program_evidence_8616(
        project,
        function_ranges,
    )
    if program is None:
        program = build_caller_return_use_program_evidence_8616(
            project,
            function_ranges,
            direct_target_resolver=_linear_call_target_8616,
            instruction_address_resolver=_instruction_address_8616,
        )
    if not program.range_census_complete:
        return CallerReturnUseEvidence8616(
            target_addr,
            CallerReturnUseVerdict8616.UNKNOWN,
            0,
            0,
            0,
            0,
            1,
            0,
            0,
            (),
        )
    resolver = _CallerReturnUseResolver8616(direct_callsite_index=program.callsites)

    normalized_target_aliases = frozenset(program.callsites.target_identity(addr) for addr in iter(target_aliases))
    census_targets = normalized_target_aliases | {program.callsites.target_identity(target_addr)}
    direct_facts = {
        callsite_addr: fact
        for candidate_target in iter(census_targets)
        for callsite_addr, fact in builtins.iter(resolver.callsites_for_target(candidate_target).items())
    }
    resolved_facts: list[CallerReturnUseFact8616] = []
    for fact in direct_facts.values():
        if fact.kind is CallsiteReturnUseKind8616.FUNCTION_RETURN and (
            program.callsites.target_identity(fact.caller_addr) in census_targets
        ):
            resolved_facts.append(
                replace(fact, excluded_recursive_passthrough=True)
            )
            continue
        if fact.kind is CallsiteReturnUseKind8616.FUNCTION_RETURN:
            fact = replace(
                fact,
                verdict=resolver.return_observed_transitively(
                    fact.caller_addr,
                    census_targets,
                ),
            )
        resolved_facts.append(fact)
    ordered_facts = tuple(sorted(resolved_facts, key=lambda fact: fact.callsite_addr))
    included_facts = tuple(
        fact for fact in iter(ordered_facts) if not fact.excluded_recursive_passthrough
    )
    excluded_count = len(ordered_facts) - len(included_facts)
    used_count = sum(
        fact.verdict is CallerReturnUseVerdict8616.USED for fact in iter(included_facts)
    )
    unused_count = sum(
        fact.verdict is CallerReturnUseVerdict8616.UNUSED for fact in iter(included_facts)
    )
    classified_count = used_count + unused_count
    failure_count = len(included_facts) - classified_count
    if used_count:
        verdict = CallerReturnUseVerdict8616.USED
    elif included_facts and operator.eq(classified_count, len(included_facts)):
        verdict = CallerReturnUseVerdict8616.UNUSED
    else:
        verdict = CallerReturnUseVerdict8616.UNKNOWN
    return CallerReturnUseEvidence8616(
        target_addr=target_addr,
        verdict=verdict,
        raw_fact_count=len(direct_facts),
        normalized_fact_count=len(direct_facts),
        classified_fact_count=classified_count,
        materialized_count=classified_count,
        failure_count=failure_count,
        used_callsite_count=used_count,
        unused_callsite_count=unused_count,
        callsite_addrs=tuple(fact.callsite_addr for fact in iter(ordered_facts)),
        excluded_callsite_count=excluded_count,
        facts=ordered_facts,
    )


def _has_adjacent_word_pair_8616(ax_offsets: set[int], dx_offsets: set[int]) -> cython.bint:
    """Return whether AX/DX stores form an adjacent word pair."""
    offset: object
    for offset in dx_offsets:
        if (offset + 2 in ax_offsets) or (offset - 2 in ax_offsets):
            return True
    return any(offset + 2 in dx_offsets or offset - 2 in dx_offsets for offset in iter(ax_offsets))


@cython.dataclasses.dataclass()
class _ReturnShapeScan8616:
    """Forward scan state for DX:AX return-shape classification."""

    store_dx_offsets: set[int] = field(default_factory=set)
    store_ax_offsets: set[int] = field(default_factory=set)
    forwarded_return_regs: set[str] = field(default_factory=set)
    forwarding_window_open: cython.bint = True
    saw_ax: cython.bint = False
    done: cython.bint = False

    @cython.ccall
    def _forwarded_push_step(self, insn: object) -> CallsiteReturnShape8616 | None:
        """Track AX/DX pushes while the forwarding window stays open."""
        if not self.forwarding_window_open:
            return None
        if _mnemonic(insn) == "push":
            operands = _instruction_operands(insn)
            pushed_reg = _operand_reg_name(insn, operands[0]) if len(operands) == 1 else None
            if pushed_reg in {"ax", "dx"}:
                self.forwarded_return_regs.add(pushed_reg)
                if {"ax", "dx"} <= self.forwarded_return_regs:
                    return CallsiteReturnShape8616.DX_AX
                return None
            self.forwarding_window_open = False
            return None
        if not _transparent_return_arg_carrier_insn_8616(insn):
            self.forwarding_window_open = False
        return None

    @cython.ccall
    def _record_store(self, insn: object) -> None:
        """Record BP/global AX/DX word stores for pair matching."""
        if _mnemonic(insn) != "mov" or len(_instruction_operands(insn)) != 2:
            return
        operands = _instruction_operands(insn)
        base, disp = _operand_mem_base_disp(insn, operands[0])
        if base in {"bp", None} and isinstance(disp, int):
            if _operand_is_reg(insn, operands[1], {"dx", "dh", "dl"}):
                self.store_dx_offsets.add(disp)
            if _operand_is_reg(insn, operands[1], {"ax", "al", "ah"}):
                self.store_ax_offsets.add(disp)
                self.saw_ax = True

    @cython.ccall
    def _step(
        self, insn: object, bounded_follow_insns: list[object], follow_index: cython.longlong
    ) -> CallsiteReturnShape8616 | None:
        """Process one post-call insn; DX_AX ends the scan, done ends the loop."""
        forwarded: object
        if _mnemonic(insn) in {"ret", "retf", "retw", "iret"}:
            self.done = True
            return None
        if _wide_return_condition_use_8616(bounded_follow_insns, follow_index):
            return CallsiteReturnShape8616.DX_AX

        forwarded = self._forwarded_push_step(insn)
        if forwarded is not None:
            return forwarded
        if is_x86_16_call_mnemonic_8616(_mnemonic(insn)):
            self.done = True
            return None

        self._record_store(insn)
        if _has_adjacent_word_pair_8616(self.store_ax_offsets, self.store_dx_offsets):
            return CallsiteReturnShape8616.DX_AX

        if _instruction_reads_return_reg(insn, {"ax", "al", "ah"}):
            self.saw_ax = True
        if _instruction_writes_return_reg(insn, {"ax", "al", "ah"}):
            self.saw_ax = True

        return None

    def run(self, bounded_follow_insns: list[object]) -> CallsiteReturnShape8616 | None:
        """Scan until a proven DX_AX shape, a barrier, or the tail census."""
        shape: object
        follow_index: object
        insn: object
        for follow_index, insn in enumerate(bounded_follow_insns):
            shape = self._step(insn, bounded_follow_insns, follow_index)
            if shape is not None:
                return shape
            if self.done:
                break
        if any(off + 2 in self.store_ax_offsets for off in iter(self.store_dx_offsets)):
            return CallsiteReturnShape8616.DX_AX
        if any(off - 2 in self.store_ax_offsets for off in iter(self.store_dx_offsets)):
            return CallsiteReturnShape8616.DX_AX
        if self.saw_ax:
            return CallsiteReturnShape8616.AX
        return None


def _return_shape_after_call(
    function: object, insns: tuple[object, ...], idx: cython.longlong, callsite_addr: cython.longlong
) -> CallsiteReturnShape8616 | None:
    follow_insns = _follow_insns_after_call_8616(function, insns, idx, callsite_addr, limit=8)
    if any(_wide_return_condition_use_8616(follow_insns, follow_index) for follow_index in range(len(follow_insns))):
        return CallsiteReturnShape8616.DX_AX
    follow_insns = _extend_follow_insns_through_direct_jumps_8616(function, follow_insns, limit=16)
    return _ReturnShapeScan8616().run(follow_insns[:16])


@cython.locals(seed=object)
def _callsite_seed_8616(
    function: object,
    callsite_addr: cython.longlong,
    target_inventory: CallsiteTargetInventory8616 | None,
) -> CallTargetSeed | None:
    """Resolve the callsite seed from inventory, neighbors, or a fresh census."""
    seed = (
        target_inventory.seed_for_callsite(callsite_addr)
        if target_inventory is not None
        else next(
            (
                candidate
                for candidate in builtins.iter(collect_neighbor_call_targets(function))
                if operator.eq(candidate.callsite_addr, callsite_addr)
            ),
            None,
        )
    )
    if seed is None and target_inventory is None:
        seed = CallsiteTargetInventory8616.collect(
            function,
            (callsite_addr,),
        ).seed_for_callsite(callsite_addr)
    return seed


@cython.ccall
def _helper_only_summary_8616(
    callsite_addr: cython.longlong,
    target_addr: int | None,
    return_addr: int | None,
    kind: str | None,
    stack_probe_helper: cython.bint,
) -> CallsiteSummary8616:
    """Build the evidence-free summary for helper-only or undecodable callsites."""
    return CallsiteSummary8616(
        callsite_addr,
        target_addr,
        return_addr,
        kind,
        None,
        (),
        None,
        None,
        None,
        stack_probe_helper,
        helper_return_state="stack_address" if stack_probe_helper else "none",
        helper_return_space="ss" if stack_probe_helper else None,
        helper_return_width=2 if stack_probe_helper else None,
        helper_return_address_kind="stack" if stack_probe_helper else "none",
    )


@cython.ccall
def _linear_fallthrough_return_addr_8616(insns: tuple[object, ...], call_idx: cython.longlong) -> int | None:
    """Return the linear fall-through address of the call instruction."""
    call_insn = insns[call_idx]
    insn_addr = _instruction_address_8616(call_insn)
    insn_size = _instruction_size_8616(call_insn)
    if isinstance(insn_addr, int) and isinstance(insn_size, int) and insn_size > 0:
        # Summary identities use linear addresses. The architectural
        # return IP remains the low word of this exact fall-through.
        return insn_addr + insn_size
    return None


@cython.ccall
def _callsite_cleanup_8616(
    function: object,
    insns: tuple[object, ...],
    call_idx: cython.longlong,
    callsite_addr: cython.longlong,
    request_cache: CallsiteSummaryRequestCache8616 | None,
) -> tuple[int | None, int | None]:
    """Return (cleanup bytes, cleanup instruction addr) for one callsite."""
    cleanup: object
    cleanup_evidence: object
    cleanup_evidence = _stack_cleanup_after_call(
        function,
        insns,
        call_idx,
        callsite_addr,
    )
    cleanup_instruction_addr = (
        cleanup_evidence.instruction_addr
        if cleanup_evidence is not None
        else None
    )
    cleanup = cleanup_evidence.amount if cleanup_evidence is not None else None
    if cleanup is None:
        cleanup = _callee_stack_cleanup_bytes_8616(
            function,
            insns[call_idx],
            request_cache=request_cache,
        )
    return cleanup, cleanup_instruction_addr


@dataclasses.dataclass(frozen=True, )
class _RawPushArgEvidence8616:
    """Pre-trim push evidence plus any proven predecessor-stack merge."""

    widths: tuple[int, ...]
    sources: tuple[_CallsiteTuple8616 | None, ...]
    instruction_addrs: tuple[int, ...]
    predecessor_stack_merge: CallsitePredecessorStackMerge8616 | None


@cython.ccall
def _better_window_arg_evidence_8616(
    function: object,
    callsite_addr: cython.longlong,
    argument_byte_limit: int | None,
    raw_arg_widths: tuple[int, ...],
    raw_arg_sources: tuple[_CallsiteTuple8616 | None, ...],
) -> tuple[tuple[int, ...], tuple[_CallsiteTuple8616 | None, ...], tuple[int, ...]] | None:
    """Retry the push scan across a linear window when block evidence is weaker."""
    window_idx: object
    window_insns = _linear_window_insns_for_callsite_8616(function, callsite_addr)
    window_idx = _find_call_index(window_insns, callsite_addr) if window_insns else None
    if window_idx is None:
        return None
    window_widths = _collect_push_args_before_call(
        function, window_insns, window_idx, argument_byte_limit
    )
    window_sources = _collect_push_arg_sources_before_call(
        function, window_insns, window_idx, argument_byte_limit
    )
    window_push_instruction_addrs = _collect_push_arg_instruction_addrs_before_call(
        function,
        window_insns,
        window_idx,
        argument_byte_limit,
    )
    window_has_better_widths = sum(window_widths) > sum(raw_arg_widths)
    window_has_same_widths_better_sources = (
        operator.eq(sum(window_widths), sum(raw_arg_widths))
        and operator.eq(len(window_widths), len(raw_arg_widths))
        and _push_arg_source_known_count_8616(window_sources)
        > _push_arg_source_known_count_8616(raw_arg_sources)
    )
    if window_has_better_widths or window_has_same_widths_better_sources:
        return window_widths, window_sources, window_push_instruction_addrs
    return None


@cython.ccall
def _raw_push_arg_evidence_8616(
    function: object,
    insns: tuple[object, ...],
    call_idx: cython.longlong,
    callsite_addr: cython.longlong,
    argument_byte_limit: int | None,
    request_cache: CallsiteSummaryRequestCache8616 | None,
) -> _RawPushArgEvidence8616:
    """Collect, predecessor-merge, callee-filter, and window-retry push evidence."""
    predecessor_stack_merge: object
    unresolved_entry_push: object
    window_evidence: object
    raw_arg_widths = _collect_push_args_before_call(function, insns, call_idx, argument_byte_limit)
    raw_arg_sources = _collect_push_arg_sources_before_call(function, insns, call_idx, argument_byte_limit)
    raw_push_instruction_addrs = _collect_push_arg_instruction_addrs_before_call(
        function,
        insns,
        call_idx,
        argument_byte_limit,
    )
    predecessor_stack_merge = None
    if _push_scan_reaches_block_entry_8616(insns, call_idx, raw_push_instruction_addrs):
        unresolved_entry_push = _unresolved_entry_push_register_8616(
            insns,
            raw_arg_sources,
            raw_push_instruction_addrs,
        )
        predecessor_stack_merge = _predecessor_stack_merge_8616(
            function,
            callsite_addr,
            join_register=unresolved_entry_push[0] if unresolved_entry_push is not None else None,
            join_push_addr=unresolved_entry_push[1] if unresolved_entry_push is not None else None,
        )
        if predecessor_stack_merge is not None:
            raw_arg_widths = predecessor_stack_merge.widths + raw_arg_widths
            raw_arg_sources = predecessor_stack_merge.sources + raw_arg_sources
            raw_push_instruction_addrs = (
                predecessor_stack_merge.representative_instruction_addrs
                + raw_push_instruction_addrs
            )
    raw_arg_widths, raw_arg_sources, raw_push_instruction_addrs = _filter_callee_saved_frame_pushes_8616(
        function,
        callsite_addr,
        raw_arg_widths,
        raw_arg_sources,
        raw_push_instruction_addrs,
        request_cache,
    )
    if (
        predecessor_stack_merge is None
        and
        isinstance(argument_byte_limit, int)
        and argument_byte_limit > 0
        and (
            sum(raw_arg_widths) < argument_byte_limit
            or _push_arg_sources_have_unknown_8616(raw_arg_sources)
        )
    ):
        window_evidence = _better_window_arg_evidence_8616(
            function,
            callsite_addr,
            argument_byte_limit,
            raw_arg_widths,
            raw_arg_sources,
        )
        if window_evidence is not None:
            raw_arg_widths, raw_arg_sources, raw_push_instruction_addrs = window_evidence
    return _RawPushArgEvidence8616(
        widths=raw_arg_widths,
        sources=raw_arg_sources,
        instruction_addrs=raw_push_instruction_addrs,
        predecessor_stack_merge=predecessor_stack_merge,
    )


@dataclasses.dataclass(frozen=True, )
class _TrimmedArgEvidence8616:
    """Cleanup-bounded argument evidence with address-break fallback."""

    arg_widths: tuple[int, ...]
    push_arg_sources: tuple[_CallsiteTuple8616 | None, ...]
    push_arg_instruction_addrs: tuple[int, ...]
    push_arg_address_break_evidence: tuple[PartialRegisterAddressBreakEvidence8616 | None, ...]


def _near_stack_word_replacement_8616(follow: Sequence[object]) -> cython.bint:
    """Recognize a contiguous POP/PUSH pair that replaces one stack word."""
    if len(follow) != 2:
        return False
    pop, push = follow
    pop_addr = _instruction_address_8616(pop)
    push_addr = _instruction_address_8616(push)
    if pop_addr is None or operator.ne(push_addr, pop_addr + 1):
        return False
    registers = {"ax", "bx", "cx", "dx", "si", "di"}
    for instruction, mnemonic in ((pop, "pop"), (push, "push")):
        operands = _instruction_operands(instruction)
        if _mnemonic(instruction) != mnemonic or len(operands) != 1:
            return False
        if not _operand_is_reg(instruction, operands[0], registers):
            return False
    return True


def _proven_word_replacement_after_call_8616(
    function: object, call: object, follow: Sequence[object], target_addr: int | None = None,
) -> cython.bint:
    """Prove a direct near call reads only the word replaced by its continuation."""
    operands = _instruction_operands(call)
    if _mnemonic(call) != "call" or len(operands) != 1 or _operand_imm_value(operands[0]) is None:
        return False
    if not _near_stack_word_replacement_8616(follow):
        return False
    if operator.ne(_instruction_address_8616(follow[0]), _call_return_addr_from_insn_8616(call)):
        return False
    resolved_target = _direct_call_target_for_insn_8616(function, call)
    if resolved_target is None or (target_addr is not None and operator.ne(target_addr, resolved_target)):
        return False
    project = _dynamic_callsite_getattr_8616(function, "project", None)
    if project is None:
        return False
    from inertia.semantics.callee_stack_effects import callee_stack_word_replacement_proven_8616

    return bool(callee_stack_word_replacement_proven_8616(project, resolved_target))


def _callee_confirmed_argument_limit_8616(
    function: object,
    insns: tuple[object, ...],
    call_idx: cython.longlong,
    callsite_addr: cython.longlong,
    target_addr: int | None,
    raw: _RawPushArgEvidence8616,
    existing_limit: int | None,
) -> int | None:
    """Bound the first call's inputs when its continuation replaces just one word."""
    if existing_limit not in (None, 0) or len(raw.widths) < 2:
        return existing_limit
    follow = _follow_insns_after_call_8616(function, insns, call_idx, callsite_addr, limit=2)
    if _proven_word_replacement_after_call_8616(function, insns[call_idx], follow, target_addr):
        return 2
    return existing_limit


def _trimmed_arg_evidence_8616(
    raw: _RawPushArgEvidence8616,
    insns: tuple[object, ...],
    argument_byte_limit: int | None,
) -> _TrimmedArgEvidence8616:
    """Trim raw push evidence to the proven cleanup byte budget."""
    arg_widths = _trim_push_args_to_stack_cleanup(raw.widths, argument_byte_limit)
    push_arg_sources = _trim_push_arg_sources_to_stack_cleanup(
        raw.widths, raw.sources, argument_byte_limit
    )
    push_arg_instruction_addrs = _trim_push_arg_instruction_addrs_to_stack_cleanup(
        raw.widths,
        raw.instruction_addrs,
        argument_byte_limit,
    )
    push_arg_address_break_evidence = (
        tuple(
            None
            if source is not None
            else collect_partial_register_address_break_8616(insns, push_addr)
            for source, push_addr in builtins.iter(zip(
                push_arg_sources,
                push_arg_instruction_addrs,
                strict=True,
            ))
        )
        if operator.eq(len(push_arg_sources), len(push_arg_instruction_addrs))
        else ()
    )
    return _TrimmedArgEvidence8616(
        arg_widths=arg_widths,
        push_arg_sources=push_arg_sources,
        push_arg_instruction_addrs=push_arg_instruction_addrs,
        push_arg_address_break_evidence=push_arg_address_break_evidence,
    )


@cython.ccall
def _logical_arg_interface_evidence_8616(
    function: object,
    target_addr: int | None,
    helper_abi_widths: tuple[int, ...] | None,
    arg_widths: tuple[int, ...],
) -> tuple[tuple[cython.longlong, ...], tuple[CallsiteArgumentClass8616, ...]]:
    """Return logical widths/classes only when they match observed evidence."""
    if helper_abi_widths is not None:
        logical_arg_widths = helper_abi_widths
        logical_arg_classes: tuple[CallsiteArgumentClass8616, ...] = ()
    else:
        logical_arg_widths, logical_arg_classes = _logical_arg_interface_for_target_8616(
            function,
            target_addr,
        )
    if operator.ne(sum(logical_arg_widths), sum(arg_widths)):
        return (), ()
    return logical_arg_widths, logical_arg_classes


@cython.ccall
def _helper_return_fields_8616(
    stack_probe_helper: cython.bint,
    return_register: str | None,
    return_used: bool | None,
    has_followup_insns: cython.bint,
) -> tuple[str, str | None, int | None, str]:
    """Return (state, space, width, address_kind) for stack-probe returns."""
    helper_return_state = "none"
    helper_return_space = None
    helper_return_width = None
    helper_return_address_kind = "none"
    if stack_probe_helper:
        if return_register not in {None, "ax"}:
            helper_return_state = "unknown"
            helper_return_address_kind = "unknown"
        elif return_used is True or not has_followup_insns:
            helper_return_state = "stack_address"
            helper_return_space = "ss"
            helper_return_width = 2
            helper_return_address_kind = "stack"
    return helper_return_state, helper_return_space, helper_return_width, helper_return_address_kind


@cython.ccall
def _summarize_callsite_impl_8616(
    function: object,
    callsite_addr: cython.longlong,
    target_inventory: CallsiteTargetInventory8616 | None,
    request_cache: CallsiteSummaryRequestCache8616 | None,
) -> CallsiteSummary8616 | None:
    """Summarize one callsite from decoded blocks and proven evidence."""
    call_idx: object
    helper_abi_widths: object
    project: object
    return_addr: int | None
    return_store: object
    seed: object
    project = _dynamic_callsite_getattr_8616(function, "project", None)
    if project is None or _dynamic_callsite_getattr_8616(_dynamic_callsite_getattr_8616(project, "arch", None), "name", None) != "86_16":
        return None

    seed = _callsite_seed_8616(function, callsite_addr, target_inventory)
    target_addr: int | None = None
    return_addr = None
    kind: str | None = None
    if seed is not None:
        target_addr = seed.target_addr
        return_addr = seed.return_addr
        kind = seed.kind

    insns = _block_insns_for_callsite(function, callsite_addr)
    target_name = _lookup_target_name_8616(function, target_addr)
    stack_probe_helper = is_x86_16_registered_stack_probe_target_8616(
        _dynamic_callsite_getattr_8616(project, "arch", None),
        target_addr,
    ) or _is_stack_probe_target_name_8616(target_name)
    if not insns:
        return _helper_only_summary_8616(
            callsite_addr, target_addr, return_addr, kind, stack_probe_helper
        )
    call_idx = _find_call_index(insns, callsite_addr)
    if call_idx is None:
        return _helper_only_summary_8616(
            callsite_addr, target_addr, return_addr, kind, stack_probe_helper
        )

    stack_probe_allocation_size = (
        _fixed_stack_probe_allocation_before_call_8616(insns, call_idx)
        if stack_probe_helper
        else None
    )

    if return_addr is None:
        return_addr = _linear_fallthrough_return_addr_8616(insns, call_idx)

    cleanup, cleanup_instruction_addr = _callsite_cleanup_8616(
        function, insns, call_idx, callsite_addr, request_cache
    )
    target_source = _call_target_source_8616(insns[call_idx])
    helper_abi_widths = known_helper_abi_widths_8616(target_name)
    argument_byte_limit = cleanup
    if (
        (not isinstance(argument_byte_limit, int) or argument_byte_limit <= 0)
        and helper_abi_widths is not None
    ):
        argument_byte_limit = sum(helper_abi_widths)
    raw = _raw_push_arg_evidence_8616(
        function,
        insns,
        call_idx,
        callsite_addr,
        argument_byte_limit,
        request_cache,
    )
    argument_byte_limit = _callee_confirmed_argument_limit_8616(
        function, insns, call_idx, callsite_addr, target_addr, raw, argument_byte_limit,
    )
    trimmed = _trimmed_arg_evidence_8616(raw, insns, argument_byte_limit)
    arg_widths = trimmed.arg_widths
    push_arg_sources = trimmed.push_arg_sources
    push_arg_instruction_addrs = trimmed.push_arg_instruction_addrs
    push_arg_address_break_evidence = trimmed.push_arg_address_break_evidence
    arg_count = len(arg_widths)
    logical_arg_widths, logical_arg_classes = _logical_arg_interface_evidence_8616(
        function, target_addr, helper_abi_widths, arg_widths
    )
    follow_insns = list(insns[call_idx + 1 : call_idx + 3])
    if len(follow_insns) < 2:
        follow_insns.extend(_next_linear_block_insns(function, callsite_addr)[: 2 - len(follow_insns)])
    has_followup_insns = bool(follow_insns)
    return_register, return_used, return_use_kind = _return_use_after_call(function, insns, call_idx, callsite_addr)
    return_shape = _return_shape_after_call(function, insns, call_idx, callsite_addr)
    return_store = _return_store_after_call(function, insns, call_idx, callsite_addr)
    return_store_destination = return_store[:2] if return_store is not None else None
    return_store_width = return_store[2] if return_store is not None else None
    return_store_instruction_addr = return_store[3] if return_store is not None else None
    if os.environ.get("INERTIA_DEBUG_CALLSITE_SUMMARY"):
        log.warning(
            "[callsite-summary] callsite=%#x call_idx=%s cleanup=%r target_source=%r raw_widths=%r raw_sources=%r widths=%r logical_widths=%r logical_classes=%r sources=%r push_addrs=%r return_register=%r return_used=%r return_shape=%r return_store=%r return_use_kind=%r",
            callsite_addr,
            call_idx,
            cleanup,
            target_source,
            raw.widths,
            raw.sources,
            arg_widths,
            logical_arg_widths,
            logical_arg_classes,
            push_arg_sources,
            push_arg_instruction_addrs,
            return_register,
            return_used,
            return_shape.value if isinstance(return_shape, CallsiteReturnShape8616) else None,
            return_store,
            return_use_kind,
        )
    (
        helper_return_state,
        helper_return_space,
        helper_return_width,
        helper_return_address_kind,
    ) = _helper_return_fields_8616(
        stack_probe_helper, return_register, return_used, has_followup_insns
    )
    return CallsiteSummary8616(
        callsite_addr=callsite_addr,
        target_addr=target_addr,
        return_addr=return_addr,
        kind=kind,
        arg_count=arg_count,
        arg_widths=arg_widths,
        stack_cleanup=cleanup,
        return_register=return_register,
        return_used=return_used,
        stack_probe_helper=stack_probe_helper,
        stack_probe_allocation_size=stack_probe_allocation_size,
        helper_return_state=helper_return_state,
        helper_return_space=helper_return_space,
        helper_return_width=helper_return_width,
        helper_return_address_kind=helper_return_address_kind,
        return_shape=return_shape.value if isinstance(return_shape, CallsiteReturnShape8616) else None,
        push_arg_sources=push_arg_sources,
        push_arg_instruction_addrs=push_arg_instruction_addrs,
        return_store_destination=return_store_destination,
        return_store_width=return_store_width,
        target_source=target_source,
        return_use_kind=return_use_kind,
        logical_arg_widths=logical_arg_widths,
        logical_arg_classes=logical_arg_classes,
        stack_cleanup_instruction_addr=cleanup_instruction_addr,
        predecessor_stack_merge=raw.predecessor_stack_merge,
        return_store_instruction_addr=return_store_instruction_addr,
        push_arg_address_break_evidence=push_arg_address_break_evidence,
    )


@cython.ccall
def summarize_x86_16_callsite(
    function: object,
    callsite_addr: cython.longlong,
    *,
    target_inventory: CallsiteTargetInventory8616 | None = None,
    request_cache: CallsiteSummaryRequestCache8616 | None = None,
) -> CallsiteSummary8616 | None:
    """Summarize argument, cleanup, and return-use facts for one callsite."""
    return _summarize_callsite_impl_8616(
        function, callsite_addr, target_inventory, request_cache
    )
