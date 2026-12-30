# cython: language_level=3, infer_types=True
"""Validate final structured branch predicates against exact ConditionIR facts.

Layer: Validation.
Responsibility: compare Structuring-tagged final C conditions with their unique
typed branch facts without recovering semantics or mutating the AST.

Package ownership contract (canonical inertia/validation package):
Owns canonical equivalence checking and validation diagnostics.
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof.
"""

from __future__ import annotations

import builtins
import dataclasses
import operator
from collections.abc import Callable, Mapping
from enum import StrEnum
from typing import TYPE_CHECKING, Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen.c import (
    CITE,
    CAssignment,
    CBinaryOp,
    CConstant,
    CDoWhileLoop,
    CForLoop,
    CFunctionCall,
    CIfBreak,
    CIfElse,
    CMultiStatementExpression,
    CUnaryOp,
    CVariable,
    CWhileLoop,
)
from angr.sim_variable import SimStackVariable

from inertia.alias.condition_register_bindings import condition_operand_storage_binding_8616
from inertia.ir.condition_ir import (
    ConditionIR,
    canonicalize_condition_storage_fingerprint_8616,
    condition_sort_key_8616,
    invert_condition_fingerprint_string_8616,
    normalize_condition_fingerprint_algebraic_8616,
    normalize_condition_fingerprint_string_8616,
)
from inertia.ir.core import IRBinaryValue, IRValue, MemSpace
from inertia.ir.function_ssa_registry import (
    FunctionSSAArtifactVerdict8616,
    registered_function_ssa_artifact_8616,
)
from inertia.ir.logical_memory_register_transfer import trace_logical_word_register_transfers_8616
from inertia.ir.logical_memory_register_transfer_contracts import (
    LogicalMemoryRegisterTransfer8616,
    LogicalMemoryRegisterTransferKind8616,
)
from inertia.ir.ssa import SSABlock
from inertia.ir.ssa_cfg import build_ssa_cfg_snapshot_8616, compute_ssa_dominators_8616
from inertia.ir.ssa_cfg_contracts import SSACFGSnapshot8616, SSADominators8616
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.lowering.call_stack_input_contracts import call_stack_context_layout_8616
from inertia.lowering.call_stack_value_uses import CallStackValueUse8616
from inertia.lowering.real_mode_linear_contracts import (
    DirectStackSlotCopy8616,
    DirectStackWriteInventory8616,
    DirectStackWriteSite8616,
    read_direct_stack_slot_copies_8616,
)
from inertia.pipeline.structured_ast_query_index import StructuredAstQueryIndex8616
from inertia.semantics.caller_return_use_contracts import CallsiteReturnUseKind8616
from inertia.semantics.callsite_summary import (
    CallsiteSummary8616,
    structured_callsite_addr_8616,
)

from .tail_validation_fingerprint import _stack_slot_fingerprint_from_slot_8616
from .validation_call_return_storage import _boolean_arms_inverted_8616
from .validation_condition_chains import validate_complete_condition_chain_8616
from .validation_condition_coverage import missing_required_condition_keys_8616
from .validation_condition_identity import (
    condition_precision_view_fingerprint_8616,
    condition_semantic_view_projection_fingerprint_8616,
    project_truncating_cast_source_sign_8616,
)
from .validation_condition_precision import condition_precision_evidence_8616, condition_precision_token_8616
from .validation_terminal_wide_conditions import TerminalWideValidation8616, validate_terminal_wide_condition_8616

if TYPE_CHECKING:
    from inertia.ir.condition_zero_input import RegisterZeroInput8616

__all__ = [
    "BranchConditionIssue8616",
    "BranchConditionIssueKind8616",
    "BranchConditionValidationReport8616",
    "CallReturnProofGate8616",
    "validate_materialized_branch_conditions_8616",
]

class BranchConditionIssueKind8616(StrEnum):
    """Contradictions between one materialized branch and typed evidence."""

    CONFLICTING_FACTS = "conflicting-facts"
    DUPLICATE_SURFACE = "duplicate-surface"
    INVALID_FINGERPRINT = "invalid-fingerprint"
    MISSING_FACT = "missing-fact"
    MISSING_SURFACE = "missing-surface"
    PREDICATE_MISMATCH = "predicate-mismatch"
    WIDE_PROOF_MISMATCH = "wide-proof-mismatch"


class CallReturnProofGate8616(StrEnum):
    """Typed gate refusing a bound call-return predicate, or ``PROVEN``.

    Members after ``PROVEN`` name, in evaluation order, the first gate a
    predicate failed. A refusal carries its cause instead of an opaque
    ``False``; no member ranks or aggregates other gates.
    """

    PROVEN = "proven"
    CANDIDATE_SHAPE = "candidate_shape"
    FACT_FAMILY = "fact_family"
    OPERANDS = "operands"
    CODEGEN_SURFACE = "codegen_surface"
    SUMMARY_MISSING = "summary_missing"
    RETURN_UNUSED = "return_unused"
    RETURN_USE_KIND = "return_use_kind"
    RETURN_ADDRESS = "return_address"
    CALLSITE_ADDRESS = "callsite_address"
    RETURN_REGISTER_TYPE = "return_register_type"
    REGISTER_UNKNOWN = "register_unknown"
    REGISTER_MISMATCH = "register_mismatch"
    CONSTANT_MISMATCH = "constant_mismatch"


class StackSlotCopyProofKind8616(StrEnum):
    """Typed verdict of reading a typed predicate's frame slot through a stack copy.

    ``PROVEN`` states that the slot holds its copied source at the predicate's
    branch. Every later member names, alone, the first reason the copy could not
    be trusted; no member ranks or aggregates other reasons.
    """

    PROVEN = "proven"
    NO_SLOT_COPY = "no_slot_copy"
    NO_READ_INSTRUCTION = "no_read_instruction"
    NO_INSTRUCTION_INVENTORY = "no_instruction_inventory"
    NARROWING_COPY = "narrowing_copy"
    COPY_AFTER_USE = "copy_after_use"
    UNDECODED_INSTRUCTION = "undecoded_instruction"
    INSTRUCTION_CLASSES_UNKNOWN = "instruction_classes_unknown"
    UNRESOLVED_BRANCH = "unresolved_branch"
    EXECUTION_BARRIER_BEFORE_USE = "execution_barrier_before_use"
    BRANCH_ENTRY_BEFORE_USE = "branch_entry_before_use"
    WRITE_BEFORE_USE = "write_before_use"
    UNPROVEN_ACCESS_BEFORE_USE = "unproven_access_before_use"


@dataclasses.dataclass(frozen=True, order=True, )
class BranchConditionIssue8616:
    """One exact JCC whose final predicate is not uniquely evidence-backed."""

    kind: BranchConditionIssueKind8616
    jcc_addr: cython.longlong
    match_count: cython.longlong = 0
    expected: str | None = None
    actual: str | None = None
    precision_candidates: tuple[str, ...] = ()
    block_addr: int | None = None
    #: The independent call-return fallback gate, not a diagnosis of a register definition.
    cause: CallReturnProofGate8616 | None = None
    #: Why each frame slot of the typed fact could not be read through its copy.
    stack_copy_causes: tuple[StackSlotCopyProofKind8616, ...] = ()

    #: Native coordinates and direct register inputs of an unavailable typed predicate.
    producer_insn: int | None = None
    operand_bind_insn: int | None = None
    register_inputs: tuple[str, ...] = ()

    def token(self) -> str:
        """Return a deterministic validation issue token."""
        token = (
            f"branch-condition:{self.kind.value}:jcc={self.jcc_addr:#x}:"
            f"matches={self.match_count}"
        )
        if self.expected is not None:
            token += f":expected={self.expected}"
        if self.block_addr is not None:
            token += f":block={self.block_addr:#x}"
        if self.actual is not None:
            token += f":actual={self.actual}"
        if self.precision_candidates:
            token += ":precision=" + "|".join(self.precision_candidates)
        if self.producer_insn is not None:
            token += f":producer={self.producer_insn:#x}"
        if self.register_inputs:
            token += ":registers=" + ",".join(self.register_inputs)
        if self.operand_bind_insn is not None:
            token += f":bind={self.operand_bind_insn:#x}"
        if self.cause is not None:
            gate = "call_return_gate" if self.register_inputs else "cause"
            token += f":{gate}={self.cause.value}"
        if self.stack_copy_causes:
            token += ":stack_copy=" + ",".join(kind.value for kind in self.stack_copy_causes)
        return token


@dataclasses.dataclass(frozen=True, )
class BranchConditionValidationReport8616:
    """Closed evidence-loop counters for materialized branch predicates."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    issues: tuple[BranchConditionIssue8616, ...] = ()

    @property
    def failure_count(self) -> cython.longlong:
        """Return the number of predicate contradictions."""
        return len(self.issues)

    @property
    def passed(self) -> cython.bint:
        """Return whether every classified predicate matches its typed fact."""
        return self.failure_count == 0 and operator.eq(self.classified_fact_count, self.materialized_count)


class _TypedConditionCodegen8616(Protocol):
    """Dynamic codegen metadata consumed at the Validation boundary."""

    _inertia_typed_conditions: object
    _inertia_callsite_summaries: dict[int, CallsiteSummary8616]
    _inertia_callsite_summary_inventory_8616: dict[int, CallsiteSummary8616]
    project: _ConditionProject8616
    cfunc: _ConditionCFunction8616


class _ConditionCFunction8616(Protocol):
    """Function identity needed to consume its proven SSA artifact."""

    addr: cython.longlong


class _ConditionArch8616(Protocol):
    """Architecture register map used at the dynamic angr boundary."""

    registers: Mapping[str, tuple[cython.longlong, cython.longlong]]


class _ConditionProject8616(Protocol):
    """Project architecture surface used by Validation."""

    arch: _ConditionArch8616


class _TaggedConditionNode8616(Protocol):
    """Third-party C AST node carrying optional Structuring tags."""

    tags: Mapping[str, object] | None


@dataclasses.dataclass(frozen=True, )
class _LogicalReloadValidationContext8616:
    """Immutable function-wide proofs reused by register reload validation."""

    snapshot: SSACFGSnapshot8616 | None
    dominators: SSADominators8616 | None
    blocks_by_addr: Mapping[cython.longlong, SSABlock]
    transfers_by_register: Mapping[
        tuple[str, cython.longlong],
        tuple[LogicalMemoryRegisterTransfer8616, ...],
    ]

    @property
    def complete(self) -> cython.bint:
        """Return whether CFG, dominance, blocks, and transfers are proven."""
        return bool(
            self.snapshot is not None
            and self.snapshot.complete
            and self.dominators is not None
            and self.dominators.complete
            and self.blocks_by_addr
        )


@cython.ccall
def _node_tags_8616(node: object) -> Mapping[str, object]:
    """Read tags at the dynamic angr C AST boundary."""
    try:
        tags = cast(_TaggedConditionNode8616, node).tags
    except AttributeError:
        return {}
    return tags if isinstance(tags, Mapping) else {}


def _materialized_conditions_8616(
    root: object,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> tuple[tuple[cython.longlong, object], ...]:
    """Return unique final conditions explicitly owned by Structuring."""
    jcc_addr: object
    condition: object
    node: object
    if query_index is not None:
        query_index.require_root(root)
    found: list[tuple[cython.longlong, object]] = []
    seen: set[cython.longlong] = set()
    nodes = query_index.nodes if query_index is not None else _iter_c_nodes_deep_8616(root)
    for node in nodes:
        candidates: tuple[object, ...] = ()
        if isinstance(node, CIfBreak):
            candidates = (node.condition,)
        elif isinstance(node, CIfElse):
            candidates = tuple(condition for condition, _body in iter(node.condition_and_nodes))
        elif isinstance(node, (CForLoop, CWhileLoop, CDoWhileLoop)):
            candidates = (node.condition,)
        for condition in candidates:
            marker = id(condition)
            tags = _node_tags_8616(condition)
            jcc_addr = tags.get("ins_addr")
            structuring_owned = (
                tags.get("inertia_structuring_condition_cfg_materialized_8616") is True
                or tags.get("inertia_typed_loop_condition_bound_8616") is True
            )
            if (
                marker in seen
                or not structuring_owned
                or not isinstance(jcc_addr, int)
            ):
                continue
            seen.add(marker)
            found.append((jcc_addr, condition))
    return tuple(found)


def _typed_conditions_8616(codegen: object) -> tuple[ConditionIR, ...]:
    """Read transferred typed conditions from the dynamic codegen boundary."""
    try:
        value = cast(_TypedConditionCodegen8616, codegen)._inertia_typed_conditions
    except AttributeError:
        return ()
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(condition for condition in iter(value) if isinstance(condition, ConditionIR))


@cython.ccall
def _bound_call_8616(operand: object) -> object:
    """Return the direct call one comparison operand carries, or ``None``.

    An operand binds a call when it is the call itself, or the owned
    call-context wrapper whose value is that call's saved result. Any other
    wrapper or expression binds no call.
    """
    layout: object
    if isinstance(operand, CFunctionCall):
        return operand
    if isinstance(operand, CMultiStatementExpression):
        layout = call_stack_context_layout_8616(
            operand, value_use=CallStackValueUse8616.VALUE,
        )
        return None if layout is None else layout.call
    return None


@cython.ccall
def _without_logical_negation_8616(candidate: object) -> object:
    """Return the comparison under any number of logical negations, else the candidate itself.

    A guard clause tests the negation of a comparison. Negation only chooses
    which way the branch goes, and the CFG owns that, so the proof reads what
    the comparison compares. Bitwise negation is arithmetic and is kept.
    """
    while isinstance(candidate, CUnaryOp) and candidate.op == "Not":
        candidate = candidate.operand
    return candidate


def _call_return_operands_8616(fact: ConditionIR, candidate: object) -> tuple:
    """Classify the compared operands, or name the gate refusing them.

    Returns either ``(gate,)`` with the refusing gate, or ``(None, zero-input
    projection, call operands, constant operands)`` for one direct call
    compared against one integer constant for (in)equality, under logical
    negation or a complementary literal Boolean ternary, or directly.
    """
    from inertia.ir.condition_zero_input import project_register_zero_input_8616

    comparison = _without_logical_negation_8616(candidate)
    # As for logical negation, CFG validation owns the branch direction.
    # Only complementary literal arms evaluate just the condition once.
    if isinstance(comparison, CITE) and _boolean_arms_inverted_8616(comparison) is not None:
        comparison = _without_logical_negation_8616(comparison.cond)
    if not isinstance(comparison, CBinaryOp) or comparison.op not in {"CmpEQ", "CmpNE"}:
        return (CallReturnProofGate8616.CANDIDATE_SHAPE,)
    input_projection = project_register_zero_input_8616(fact)
    if fact.op not in {"eq", "ne"} and input_projection is None:
        return (CallReturnProofGate8616.FACT_FAMILY,)
    operands = (comparison.lhs, comparison.rhs)
    calls = tuple(
        call for call in (_bound_call_8616(operand) for operand in iter(operands))
        if call is not None
    )
    constants = tuple(operand for operand in iter(operands) if isinstance(operand, CConstant))
    if len(calls) != 1 or len(constants) != 1 or not isinstance(constants[0].value, int):
        return (CallReturnProofGate8616.OPERANDS,)
    return (None, input_projection, calls, constants)


def _bound_call_summary_8616(
    codegen: object, fact: ConditionIR, call: object, callsite_addr: object,
) -> tuple:
    """Bind the call's summary to this condition, or name the gate refusing it.

    Returns either ``(gate,)``, or ``(None, summary, return register
    slice)`` when the summary uses the return register under this
    condition's block and callsite.
    """
    surface = cast(_TypedConditionCodegen8616, codegen)
    try:
        summary = surface._inertia_callsite_summaries.get(id(call))
        if summary is None and isinstance(callsite_addr, int):
            summary = surface._inertia_callsite_summary_inventory_8616.get(callsite_addr)
        registers = surface.project.arch.registers
    except AttributeError:
        return (CallReturnProofGate8616.CODEGEN_SURFACE,)
    if not isinstance(summary, CallsiteSummary8616):
        return (CallReturnProofGate8616.SUMMARY_MISSING,)
    if summary.return_used is not True:
        return (CallReturnProofGate8616.RETURN_UNUSED,)
    if summary.return_use_kind is not CallsiteReturnUseKind8616.CONDITION:
        return (CallReturnProofGate8616.RETURN_USE_KIND,)
    if operator.ne(summary.return_addr, fact.block_addr):
        return (CallReturnProofGate8616.RETURN_ADDRESS,)
    if operator.ne(callsite_addr, summary.callsite_addr):
        return (CallReturnProofGate8616.CALLSITE_ADDRESS,)
    if not isinstance(summary.return_register, str):
        return (CallReturnProofGate8616.RETURN_REGISTER_TYPE,)
    register = registers.get(summary.return_register.lower())
    if register is None:
        return (CallReturnProofGate8616.REGISTER_UNKNOWN,)
    return (None, summary, register)


def _tested_storage_matches_8616(
    fact: ConditionIR, register: tuple[int, int],
    projection: RegisterZeroInput8616 | None, constant: object,
) -> CallReturnProofGate8616:
    """Check the tested storage against the return register and the compared constant."""
    values = (fact.lhs, fact.rhs)
    register_matches = any(
        isinstance(value, IRValue)
        and value.space is MemSpace.REG
        and (int(value.offset), int(value.size or register[1])) == (int(register[0]), int(register[1]))
        for value in iter(values)
    )
    if not register_matches:
        return CallReturnProofGate8616.REGISTER_MISMATCH
    constant_matches = (
        projection is not None and operator.eq(projection.constant, constant)
    ) or any(
        isinstance(value, IRValue)
        and value.space is MemSpace.CONST
        and operator.eq(value.const, constant)
        for value in iter(values)
    )
    if not constant_matches:
        return CallReturnProofGate8616.CONSTANT_MISMATCH
    return CallReturnProofGate8616.PROVEN


def _call_return_proof_gate_8616(
    codegen: object,
    fact: ConditionIR,
    candidate: object,
) -> CallReturnProofGate8616:
    """Return the first gate refusing a bound call predicate, or ``PROVEN``.

    The predicate is equivalent to its return-register comparison when one
    direct call — bare or carried by its owned call-context wrapper — and one
    integer constant are compared for (in)equality and the call's summary
    binds the exact return register, return address and callsite of the
    tested condition. A logical negation of that comparison is the same
    predicate: it only chooses the branch. An arithmetic producer on the
    return register (``inc``/``dec``) projects the zero test onto the call
    result; an equality fact carries its constant itself.
    """
    operands = _call_return_operands_8616(fact, candidate)
    if operands[0] is not None:
        return operands[0]
    input_projection, calls, constants = operands[1], operands[2], operands[3]
    callsite_addr = structured_callsite_addr_8616(calls[0])
    bound = _bound_call_summary_8616(codegen, fact, calls[0], callsite_addr)
    if bound[0] is not None:
        return bound[0]
    return _tested_storage_matches_8616(fact, bound[2], input_projection, constants[0].value)


def _proven_call_return_condition_8616(
    codegen: object,
    fact: ConditionIR,
    candidate: object,
) -> cython.bint:
    """Prove a bound call predicate equivalent to its AX-family comparison."""
    return (
        _call_return_proof_gate_8616(codegen, fact, candidate)
        is CallReturnProofGate8616.PROVEN
    )


def _proven_stored_call_return_condition_8616(
    codegen: object,
    fact: ConditionIR,
    candidate: object,
) -> cython.bint:
    """Accept a condition bound to the exact stack store of a call return."""
    summary: object
    comparison = _without_logical_negation_8616(candidate)
    if not isinstance(comparison, CBinaryOp) or comparison.op not in {"CmpEQ", "CmpNE"}:
        return False
    surface = cast(_TypedConditionCodegen8616, codegen)
    stack_nodes = tuple(
        node.variable
        for node in builtins.iter(_iter_c_nodes_deep_8616(comparison))
        if isinstance(node, CVariable)
        and isinstance(node.variable, SimStackVariable)
        and node.variable.base == "bp"
    )
    if len(stack_nodes) != 1:
        return False
    variable = stack_nodes[0]
    offset = variable.offset
    size = variable.size
    if not isinstance(offset, int) or not isinstance(size, int):
        return False
    for summary in surface._inertia_callsite_summary_inventory_8616.values():
        if not isinstance(summary, CallsiteSummary8616) or summary.return_use_kind is not CallsiteReturnUseKind8616.VALUE:
            continue
        if operator.ne(summary.return_addr, fact.block_addr) or operator.ne(summary.return_store_destination, ("bp", offset)):
            continue
        if operator.eq(summary.return_store_width, size) and summary.return_used is True:
            return True
    return False


@cython.ccall
def _normalized_fingerprint_8616(
    fingerprint: str,
    normalizer: Callable[[str], str] | None,
) -> str:
    """Canonicalize one semantic condition fingerprint."""
    normalized = str(
        normalize_condition_fingerprint_algebraic_8616(
            normalize_condition_fingerprint_string_8616(
                canonicalize_condition_storage_fingerprint_8616(project_truncating_cast_source_sign_8616(fingerprint))
            )
        )
    )
    if normalizer is not None:
        normalized = str(
            normalize_condition_fingerprint_algebraic_8616(
                normalize_condition_fingerprint_string_8616(
                    canonicalize_condition_storage_fingerprint_8616(
                        project_truncating_cast_source_sign_8616(normalizer(normalized))
                    )
                )
            )
        )
    return normalized


def _logical_reload_address_fingerprint_8616(
    transfer: LogicalMemoryRegisterTransfer8616,
) -> str | None:
    """Serialize one proven segmented logical reload using validation grammar."""
    address = transfer.access.address
    if address.space not in {MemSpace.DS, MemSpace.ES, MemSpace.SS}:
        return None
    base_names = tuple(
        value.name.lower()
        for value in iter(address.base_values)
        if value.space is MemSpace.REG and isinstance(value.name, str)
    )
    if operator.ne(base_names, address.base):
        return None
    parts = [f"reg:{name}" for name in iter(base_names)]
    if address.offset or not parts:
        parts.append(f"const:{address.offset & 0xFFFF}")
    return (
        f"Dereference(Add(Mul(reg:{address.space.value},const:16),"
        f"{','.join(parts)}))"
    )


@cython.ccall
def _empty_logical_reload_validation_context_8616() -> _LogicalReloadValidationContext8616:
    """Return an explicit unproven logical-reload validation context."""
    return _LogicalReloadValidationContext8616(None, None, {}, {})


def _direct_register_names_8616(fact: ConditionIR) -> tuple[str, ...]:
    """Retain register operand order without implying which binding was unavailable."""
    return tuple(value.name for value in _condition_register_operands_8616(fact) if isinstance(value.name, str))


def _condition_register_operands_8616(fact: ConditionIR) -> tuple[IRValue, ...]:
    """Return named register operands that may have a proven memory origin."""
    return tuple(
        value
        for value in iter((fact.lhs, fact.rhs))
        if isinstance(value, IRValue)
        and value.space is MemSpace.REG
        and isinstance(value.name, str)
    )


@cython.ccall
def _build_logical_reload_validation_context_8616(
    codegen: object,
) -> _LogicalReloadValidationContext8616:
    """Build function-wide CFG and reload indexes once for validation."""
    logical_memory: object
    traced: object
    surface = cast(_TypedConditionCodegen8616, codegen)
    try:
        resolution = registered_function_ssa_artifact_8616(
            surface.project,
            surface.cfunc.addr,
        )
    except AttributeError:
        return _empty_logical_reload_validation_context_8616()
    if resolution.verdict is not FunctionSSAArtifactVerdict8616.PROVEN or resolution.artifact is None:
        return _empty_logical_reload_validation_context_8616()
    logical_memory = resolution.artifact.logical_memory
    if logical_memory is None or not logical_memory.closed:
        return _empty_logical_reload_validation_context_8616()
    snapshot = build_ssa_cfg_snapshot_8616(resolution.artifact)
    dominators = compute_ssa_dominators_8616(snapshot)
    if not snapshot.complete or not dominators.complete:
        return _empty_logical_reload_validation_context_8616()
    transfers_by_register: dict[
        tuple[str, cython.longlong],
        list[LogicalMemoryRegisterTransfer8616],
    ] = {}
    for traced in trace_logical_word_register_transfers_8616(
        resolution.artifact,
        logical_memory.accesses,
    ):
        if not (
            isinstance(traced, LogicalMemoryRegisterTransfer8616)
            and traced.kind is LogicalMemoryRegisterTransferKind8616.RELOAD
            and traced.complete
            and isinstance(traced.register.name, str)
        ):
            continue
        key = (traced.register.name.lower(), traced.register.size)
        transfers_by_register.setdefault(key, []).append(traced)
    return _LogicalReloadValidationContext8616(
        snapshot,
        dominators,
        {block.addr: block for block in iter(resolution.artifact.blocks)},
        {
            key: tuple(transfers)
            for key, transfers in builtins.iter(transfers_by_register.items())
        },
    )


@cython.ccall
def _proven_logical_reload_condition_fingerprints_8616(
    codegen: object,
    fact: ConditionIR,
    expected: str,
    normalizer: Callable[[str], str] | None,
    context: _LogicalReloadValidationContext8616 | None = None,
) -> frozenset[str]:
    """Project exact versioned register operands through proven logical reloads."""
    address_fingerprint: object
    condition_block: object
    condition_insn: object
    dominators: object
    previous: object
    snapshot: object
    operand: object
    condition_block, condition_insn = fact.block_addr, fact.src_insn
    if condition_block is None or condition_insn is None:
        return frozenset()
    register_operands = _condition_register_operands_8616(fact)
    if not register_operands:
        return frozenset()
    active_context = context or _build_logical_reload_validation_context_8616(codegen)
    if not active_context.complete:
        return frozenset()
    snapshot = active_context.snapshot
    dominators = active_context.dominators
    if snapshot is None or dominators is None:
        return frozenset()
    replacements: dict[str, str] = {}
    for operand in register_operands:
        if operand.name is None:
            continue
        register_name = operand.name.lower()
        address_fingerprint = _operand_reload_fingerprint_8616(
            active_context,
            snapshot,
            dominators,
            operand,
            register_name,
            condition_block,
            condition_insn,
        )
        if address_fingerprint is None:
            continue
        token = f"reg:{register_name}"
        previous = replacements.get(token)
        if previous is not None and operator.ne(previous, address_fingerprint):
            return frozenset()
        replacements[token] = address_fingerprint
    if not replacements:
        return frozenset()
    return _projected_reload_fingerprints_8616(expected, replacements, normalizer)


def _nearest_reload_transfer_8616(
    dominators: SSADominators8616,
    candidates: tuple[LogicalMemoryRegisterTransfer8616, ...],
) -> LogicalMemoryRegisterTransfer8616:
    """Return the deepest dominating transfer, tie-broken by latest instruction."""
    depths = {
        transfer.register_site.block_addr: len(
            dominators.dominators(transfer.register_site.block_addr) or ()
        )
        for transfer in iter(candidates)
    }
    nearest_depth = max(depths.values())
    nearest = tuple(
        transfer
        for transfer in iter(candidates)
        if operator.eq(depths[transfer.register_site.block_addr], nearest_depth)
    )
    return max(nearest, key=lambda transfer: transfer.register_site.instr_addr)


@cython.ccall
def _reload_path_blocks_8616(
    snapshot: SSACFGSnapshot8616,
    source_block: cython.longlong,
    target_block: cython.longlong,
) -> set[int]:
    """Return blocks lying on forward paths from the transfer site to the condition."""
    block_addr: object
    predecessor: object
    successor: object
    forward = {source_block}
    pending = [source_block]
    while pending:
        block_addr = pending.pop()
        if operator.eq(block_addr, target_block):
            continue
        for successor in snapshot.successors(block_addr) or ():
            if successor not in forward:
                forward.add(successor)
                pending.append(successor)
    reverse = {target_block}
    pending = [target_block]
    while pending:
        block_addr = pending.pop()
        if operator.eq(block_addr, source_block):
            continue
        for predecessor in snapshot.predecessors(block_addr) or ():
            if predecessor not in reverse:
                reverse.add(predecessor)
                pending.append(predecessor)
    return forward & reverse


@cython.ccall
def _reload_path_stable_8616(
    context: _LogicalReloadValidationContext8616,
    path_blocks: set[int],
    candidate: LogicalMemoryRegisterTransfer8616,
    condition_block: cython.longlong,
    condition_insn: cython.longlong,
    covered_names: set[str],
) -> cython.bint:
    """Check no path instruction rewrites the register or its address bases."""
    block: object
    block_addr: object
    instr_index: object
    instruction: object
    for block_addr in path_blocks:
        block = context.blocks_by_addr.get(block_addr)
        if block is None:
            return False
        for instr_index, instruction in enumerate(block.instrs):
            if (
                operator.eq(block_addr, candidate.register_site.block_addr)
                and instr_index <= candidate.register_site.instr_index
            ):
                continue
            if block_addr == condition_block:
                if instruction.addr is None:
                    return False
                if instruction.addr >= condition_insn:
                    continue
            destination = instruction.dst
            if instruction.op in {"CALL", "STORE"}:
                return False
            if (
                isinstance(destination, IRValue)
                and destination.space is MemSpace.REG
                and isinstance(destination.name, str)
                and destination.name.lower() in covered_names
            ):
                return False
    return True


def _operand_reload_fingerprint_8616(
    context: _LogicalReloadValidationContext8616,
    snapshot: SSACFGSnapshot8616,
    dominators: SSADominators8616,
    operand: IRValue,
    register_name: str,
    condition_block: cython.longlong,
    condition_insn: cython.longlong,
) -> str | None:
    """Return the proven reload fingerprint for one register operand."""
    candidates = tuple(
        transfer
        for transfer in builtins.iter(context.transfers_by_register.get((register_name, operand.size), ()))
        if operator.eq(transfer.register.size, operand.size)
        and dominators.dominates(transfer.register_site.block_addr, condition_block) is True
        and (
            operator.ne(transfer.register_site.block_addr, condition_block)
            or transfer.register_site.instr_addr < condition_insn
        )
    )
    if not candidates:
        return None
    candidate = _nearest_reload_transfer_8616(dominators, candidates)
    base_registers = {
        value.name.lower()
        for value in iter(candidate.access.address.base_values)
        if value.space is MemSpace.REG and isinstance(value.name, str)
    }
    path_blocks = _reload_path_blocks_8616(
        snapshot, candidate.register_site.block_addr, condition_block
    )
    if (
        candidate.register_site.block_addr not in path_blocks
        or condition_block not in path_blocks
    ):
        return None
    if not _reload_path_stable_8616(
        context,
        path_blocks,
        candidate,
        condition_block,
        condition_insn,
        {register_name, } | set(base_registers),
    ):
        return None
    return _logical_reload_address_fingerprint_8616(candidate)


def _projected_reload_fingerprints_8616(
    expected: str,
    replacements: dict[str, str],
    normalizer: Callable[[str], str] | None,
) -> frozenset[str]:
    """Apply register-token replacements and return normalized fingerprints."""
    inverted_raw: object
    replacement: object
    token: object
    projected = expected
    for token, replacement in sorted(replacements.items()):
        projected = projected.replace(token, replacement)
    normalized = _normalized_fingerprint_8616(projected, normalizer)
    inverted_raw = invert_condition_fingerprint_string_8616(projected)
    inverted = (
        _normalized_fingerprint_8616(inverted_raw, normalizer)
        if inverted_raw is not None
        else None
    )
    return frozenset(value for value in iter((normalized, inverted)) if value is not None)


@cython.ccall
def _is_induction_update_8616(iterator: object) -> cython.bint:
    """Check the statement is ``lhs = lhs +/- const`` in C form."""
    return (
        isinstance(iterator, CAssignment)
        and isinstance(iterator.lhs, CVariable)
        and _binary_induction_rhs_8616(iterator.rhs)
    )


@cython.ccall
def _binary_induction_rhs_8616(rhs: object) -> cython.bint:
    """Check the assignment RHS is ``variable +/- constant``."""
    return (
        isinstance(rhs, CBinaryOp)
        and rhs.op in {"Add", "Sub"}
        and isinstance(rhs.lhs, CVariable)
        and isinstance(rhs.rhs, CConstant)
    )


def _post_body_do_while_fingerprint_8616(
    root: object,
    candidate: object,
    condition_fingerprint: Callable[[object], str],
) -> str | None:
    """Return the guard fingerprint after one proven terminal induction update.

    Dynamic boundary: loop bodies are third-party angr C-AST nodes whose
    statement container is not part of an owned Inertia contract.
    """
    loops = tuple(
        node
        for node in builtins.iter(_iter_c_nodes_deep_8616(root))
        if isinstance(node, CDoWhileLoop) and node.condition is candidate
    )
    if len(loops) != 1 or not isinstance(candidate, CBinaryOp):
        return None
    statements = tuple(getattr(loops[0].body, "statements", ()) or ())
    if not statements:
        return None
    iterator = statements[-1]
    if not _is_induction_update_8616(iterator):
        return None
    target = condition_fingerprint(iterator.lhs)
    if operator.ne(condition_fingerprint(iterator.rhs.lhs), target):
        return None
    replacement = condition_fingerprint(iterator.rhs)
    occurrence_count = 0

    def _fingerprint(node: object) -> str:
        nonlocal occurrence_count
        if isinstance(node, CVariable) and operator.eq(condition_fingerprint(node), target):
            occurrence_count += 1
            return replacement
        if isinstance(node, CBinaryOp):
            return f"{node.op}({_fingerprint(node.lhs)},{_fingerprint(node.rhs)})"
        return condition_fingerprint(node)

    result = _fingerprint(candidate)
    return result if occurrence_count == 1 else None


@cython.ccall
def _jcc_surface_groups_8616(
    surfaces: tuple[tuple[int, object], ...],
) -> dict[int, list[object]]:
    """Group materialized condition surfaces by their Jcc address."""
    condition: object
    jcc_addr: object
    surfaces_by_jcc: dict[cython.longlong, list[object]] = {}
    for jcc_addr, condition in surfaces:
        surfaces_by_jcc.setdefault(jcc_addr, []).append(condition)
    return surfaces_by_jcc


@cython.ccall
def _condition_fact_index_8616(
    typed_conditions: tuple[ConditionIR, ...],
) -> dict[int, dict[tuple[object, ...], ConditionIR]]:
    """Index typed condition facts by their Jcc instruction address."""
    fact: object
    facts_by_jcc: dict[cython.longlong, dict[tuple[object, ...], ConditionIR]] = {}
    for fact in typed_conditions:
        if isinstance(fact.src_insn, int):
            facts_by_jcc.setdefault(fact.src_insn, {})[
                condition_sort_key_8616(fact)
            ] = fact
    return facts_by_jcc


@cython.ccall
def _precision_evidence_maps_8616(
    codegen: object,
) -> tuple[dict[cython.longlong, set[str]], dict[cython.longlong, set[str]]]:
    """Index precision-after and integer-view evidence by Jcc address."""
    evidence: object
    precision_after_by_jcc: dict[cython.longlong, set[str]] = {}
    precision_views_by_jcc: dict[cython.longlong, set[str]] = {}
    for evidence in condition_precision_evidence_8616(codegen):
        if isinstance(evidence.jcc_addr, int):
            precision_after_by_jcc.setdefault(evidence.jcc_addr, set()).add(
                evidence.after
            )
            if evidence.after_integer_view is not None:
                precision_views_by_jcc.setdefault(evidence.jcc_addr, set()).add(
                    evidence.after_integer_view
                )
    return precision_after_by_jcc, precision_views_by_jcc


@dataclasses.dataclass(frozen=True, )
class _JccFingerprintViews8616:
    """All normalized fingerprint projections for one condition surface."""

    expected: str
    actual: str
    actual_precision: str
    semantic_view: str | None
    post_body: str | None
    inverted: str | None
    inverted_actual: object = None


@cython.dataclasses.dataclass()
class _BranchValidationContext8616:
    """Shared evidence reused across per-Jcc surface validation."""

    codegen: object
    root: object
    condition_fingerprint: Callable[[object], str]
    condition_ir_fingerprint: Callable[[ConditionIR], str | None]
    condition_fingerprint_normalizer: Callable[[str], str] | None
    facts_by_jcc: dict[int, dict[tuple[object, ...], ConditionIR]]
    precision_after_by_jcc: dict[int, set[str]]
    precision_views_by_jcc: dict[int, set[str]]
    logical_reload_context: _LogicalReloadValidationContext8616 | None = None


@cython.ccall
def _jcc_fingerprint_views_8616(
    vctx: _BranchValidationContext8616,
    fact: ConditionIR,
    candidate: object,
    expected_raw: str,
) -> _JccFingerprintViews8616:
    """Compute every normalized fingerprint projection for one surface."""
    inverted_raw: object
    post_body_raw: object
    semantic_view_raw: object
    actual_raw = vctx.condition_fingerprint(candidate)
    # A guard clause negates the comparison. Negation only chooses the branch,
    # and the fingerprint path reads either polarity, so the cast-aware view
    # reads the comparison beneath the negation.
    semantic_view_raw = condition_semantic_view_projection_fingerprint_8616(
        fact,
        _without_logical_negation_8616(candidate),
        condition_fingerprint=vctx.condition_fingerprint,
    )
    post_body_raw = _post_body_do_while_fingerprint_8616(
        vctx.root,
        candidate,
        vctx.condition_fingerprint,
    )
    inverted_raw = invert_condition_fingerprint_string_8616(expected_raw)
    inverted_actual_raw = invert_condition_fingerprint_string_8616(actual_raw)
    return _JccFingerprintViews8616(
        expected=_normalized_fingerprint_8616(
            expected_raw, vctx.condition_fingerprint_normalizer
        ),
        actual=_normalized_fingerprint_8616(
            actual_raw, vctx.condition_fingerprint_normalizer
        ),
        actual_precision=condition_precision_token_8616(actual_raw),
        semantic_view=(
            _normalized_fingerprint_8616(
                semantic_view_raw, vctx.condition_fingerprint_normalizer
            )
            if semantic_view_raw is not None
            else None
        ),
        post_body=(
            _normalized_fingerprint_8616(
                post_body_raw, vctx.condition_fingerprint_normalizer
            )
            if post_body_raw is not None
            else None
        ),
        inverted=(
            _normalized_fingerprint_8616(
                inverted_raw, vctx.condition_fingerprint_normalizer
            )
            if inverted_raw is not None
            else None
        ),
        inverted_actual=(
            _normalized_fingerprint_8616(
                inverted_actual_raw, vctx.condition_fingerprint_normalizer
            )
            if inverted_actual_raw is not None
            else None
        ),
    )


def _is_frame_slot_read_8616(node: IRValue) -> cython.bint:
    """Return whether a typed value reads a fixed-width ``SS:[bp+offset]`` frame slot."""
    return bool(
        node.space is MemSpace.SS
        and node.name == "bp"
        and node.index is None
        and isinstance(node.offset, int)
        and isinstance(node.size, int)
        and node.size > 0
    )


def _collect_stack_slot_leaves_8616(node: object, leaves: list) -> None:
    """Append the frame slot reads below one typed operand."""
    if isinstance(node, IRBinaryValue):
        _collect_stack_slot_leaves_8616(node.lhs, leaves)
        _collect_stack_slot_leaves_8616(node.rhs, leaves)
    elif isinstance(node, IRValue) and _is_frame_slot_read_8616(node):
        leaves.append(node)


def _condition_stack_slot_operands_8616(fact: ConditionIR) -> tuple[IRValue, ...]:
    """Return the distinct frame slot reads of a typed condition's two operands.

    A register operand stands for the exact value its proven binding holds, the
    same resolution the Structuring materializer applies before rendering.
    """
    leaves: list[IRValue] = []
    _collect_stack_slot_leaves_8616(condition_operand_storage_binding_8616(fact, fact.lhs), leaves)
    _collect_stack_slot_leaves_8616(condition_operand_storage_binding_8616(fact, fact.rhs), leaves)
    operands: list[IRValue] = []
    for leaf in leaves:
        seen = False
        for known in operands:
            if leaf is known:
                seen = True
                break
        if not seen:
            operands.append(leaf)
    return tuple(operands)


def _stack_ranges_overlap_8616(
    first_offset: cython.longlong,
    first_width: cython.longlong,
    second_offset: cython.longlong,
    second_width: cython.longlong,
) -> cython.bint:
    """Return whether two BP-relative byte ranges share a byte."""
    return bool(first_offset < second_offset + second_width and second_offset < first_offset + first_width)


@cython.ccall
def _stack_copy_run_is_straight_8616(
    copy: DirectStackSlotCopy8616,
    read_addr: cython.longlong,
    jcc_addr: cython.longlong,
    inventory: DirectStackWriteInventory8616,
) -> StackSlotCopyProofKind8616:
    """Prove that the copy, its typed read and the branch lie in one straight-line decoded run.

    No control transfer, implicit-memory form, branch target or unresolved branch
    may fall between the copy and the branch: every execution that reaches the
    branch after the copy passes through the whole run exactly once.
    """
    store_addr = copy.ins_addr
    if not (operator.lt(store_addr, read_addr) and operator.lt(read_addr, jcc_addr)):
        return StackSlotCopyProofKind8616.COPY_AFTER_USE
    decoded = cast(frozenset[int], inventory.decoded_instruction_addrs)
    if store_addr not in decoded or read_addr not in decoded or jcc_addr not in decoded:
        return StackSlotCopyProofKind8616.UNDECODED_INSTRUCTION
    if not inventory.instruction_classes_complete:
        return StackSlotCopyProofKind8616.INSTRUCTION_CLASSES_UNKNOWN
    if inventory.unresolved_branch_addrs:
        return StackSlotCopyProofKind8616.UNRESOLVED_BRANCH
    for barrier in inventory.execution_barrier_addrs:
        if operator.le(store_addr, barrier) and operator.lt(barrier, jcc_addr):
            return StackSlotCopyProofKind8616.EXECUTION_BARRIER_BEFORE_USE
    for target in inventory.branch_target_addrs:
        if operator.lt(store_addr, target) and operator.le(target, jcc_addr):
            return StackSlotCopyProofKind8616.BRANCH_ENTRY_BEFORE_USE
    return StackSlotCopyProofKind8616.PROVEN


def _stack_copy_slots_untouched_8616(
    copy: DirectStackSlotCopy8616,
    jcc_addr: cython.longlong,
    own_reads: tuple[tuple[object, object, object], ...],
    inventory: DirectStackWriteInventory8616,
) -> StackSlotCopyProofKind8616:
    """Prove that no inventoried BP-relative access rewrote either copied slot before the branch.

    A BP-relative access the inventory did not classify as a write counts only
    when Capstone proved it a read or when the typed fact itself names it as its
    own read of that slot.
    """
    proven_reads: tuple[tuple[object, object, object], ...]
    reads: tuple[DirectStackWriteSite8616, ...]
    site: DirectStackWriteSite8616
    sites: tuple[DirectStackWriteSite8616, ...]
    store_addr = copy.ins_addr
    reads = cast(tuple[DirectStackWriteSite8616, ...], inventory.read_sites)
    proven_reads = _access_triples_8616(reads)
    for is_unclassified in (False, True):
        sites = cast(
            tuple[DirectStackWriteSite8616, ...],
            inventory.unknown_write_sites if is_unclassified else inventory.write_sites,
        )
        for site in sites:
            if not (operator.lt(store_addr, site.ins_addr) and operator.lt(site.ins_addr, jcc_addr)):
                continue
            if not (
                _stack_ranges_overlap_8616(site.dst_offset, site.width, copy.dst_offset, copy.width)
                or _stack_ranges_overlap_8616(site.dst_offset, site.width, copy.source_offset, copy.width)
            ):
                continue
            if is_unclassified and (_names_access_8616(proven_reads, site) or _names_access_8616(own_reads, site)):
                continue
            return (
                StackSlotCopyProofKind8616.UNPROVEN_ACCESS_BEFORE_USE
                if is_unclassified
                else StackSlotCopyProofKind8616.WRITE_BEFORE_USE
            )
    return StackSlotCopyProofKind8616.PROVEN


@cython.ccall
def _access_triples_8616(
    sites: tuple[DirectStackWriteSite8616, ...],
) -> tuple[tuple[object, object, object], ...]:
    """Return ``(offset, width, instruction)`` for every BP-relative access of a sequence."""
    triples: list[tuple[object, object, object]] = []
    for site in sites:
        triples.append((site.dst_offset, site.width, site.ins_addr))
    return tuple(triples)


@cython.ccall
def _names_access_8616(
    accesses: tuple[tuple[object, object, object], ...],
    site: DirectStackWriteSite8616,
) -> cython.bint:
    """Return whether ``(offset, width, instruction)`` accesses name one exact BP-relative access."""
    for access in accesses:
        if access == (site.dst_offset, site.width, site.ins_addr):
            return True
    return False


@cython.ccall
def _unique_stack_read_before_use_8616(
    copy: DirectStackSlotCopy8616,
    jcc_addr: cython.longlong,
    inventory: DirectStackWriteInventory8616,
) -> object:
    """Return the one proven read of the copied slot between the copy and the branch, else ``None``."""
    found: object = None
    reads = cast(tuple[DirectStackWriteSite8616, ...], inventory.read_sites)
    for site in reads:
        if (
            operator.eq(site.dst_offset, copy.dst_offset)
            and operator.eq(site.width, copy.width)
            and operator.lt(copy.ins_addr, site.ins_addr)
            and operator.lt(site.ins_addr, jcc_addr)
        ):
            if found is not None:
                return None
            found = site.ins_addr
    return found


@cython.ccall
def _prove_stack_slot_copy_8616(
    operand: IRValue,
    jcc_addr: cython.longlong,
    own_reads: tuple[tuple[object, object, object], ...],
    copies: tuple[DirectStackSlotCopy8616, ...],
    inventory: DirectStackWriteInventory8616 | None,
) -> tuple[StackSlotCopyProofKind8616, object]:
    """Prove that a typed frame slot holds its copied source at the branch's use.

    The copy must be a materialized same-width copy of the whole slot; among the
    candidates the verdict is the last one examined, so a refusal names why the
    latest usable copy failed. ``own_reads`` are the ``(offset, width, instruction)``
    frame reads the typed fact itself names; a slot value that carries no read
    instruction (a register binding composed from the slot) is anchored at the one
    proven read of that exact slot between the copy and the branch.
    """
    read_addr: object
    verdict: StackSlotCopyProofKind8616
    offset = operand.offset
    size = operand.size
    if inventory is None:
        return StackSlotCopyProofKind8616.NO_INSTRUCTION_INVENTORY, None
    verdict = StackSlotCopyProofKind8616.NO_SLOT_COPY
    for copy in copies:
        if operator.ne(copy.dst_offset, offset) or operator.ne(copy.width, size):
            continue
        if copy.source_sign_extend or (
            copy.source_access_width is not None and operator.ne(copy.source_access_width, copy.width)
        ):
            verdict = StackSlotCopyProofKind8616.NARROWING_COPY
            continue
        read_addr = operand.memory_access_insn
        if not isinstance(read_addr, int):
            read_addr = _unique_stack_read_before_use_8616(copy, jcc_addr, inventory)
        if not isinstance(read_addr, int):
            verdict = StackSlotCopyProofKind8616.NO_READ_INSTRUCTION
            continue
        verdict = _stack_copy_run_is_straight_8616(copy, read_addr, jcc_addr, inventory)
        if verdict is StackSlotCopyProofKind8616.PROVEN:
            verdict = _stack_copy_slots_untouched_8616(copy, jcc_addr, own_reads, inventory)
        if verdict is StackSlotCopyProofKind8616.PROVEN:
            return verdict, copy.source_offset
    return verdict, None


@cython.ccall
def _proven_stack_copy_condition_fingerprints_8616(
    codegen: object,
    fact: ConditionIR,
    expected: str,
    normalizer: Callable[[str], str] | None,
) -> tuple[frozenset[str], tuple[StackSlotCopyProofKind8616, ...]]:
    """Project a typed predicate's frame slots through the stack copies they hold.

    Widening copy propagation replaces the read of a copied frame slot with its
    source. The projected expected fingerprint is offered only for a slot whose
    materialized copy Lowering proved and whose straight-line run to the branch
    the decoded instruction inventory shows free of writes and control flow; the
    second result names why every other slot stayed unproven.
    """
    kind: StackSlotCopyProofKind8616
    operand: IRValue
    source: object
    operands = _condition_stack_slot_operands_8616(fact)
    if not operands or fact.src_insn is None:
        return frozenset(), ()
    # Dynamic codegen boundary: Lowering attaches its instruction inventory to the third-party angr codegen.
    inventory = getattr(codegen, "_inertia_direct_stack_write_inventory_8616", None)
    # Dynamic codegen boundary: Lowering attaches its materialized stack move records to the third-party angr codegen.
    read = read_direct_stack_slot_copies_8616(getattr(codegen, "_inertia_direct_stack_move_evidence_8616", None))
    own_reads: list[tuple[object, object, object]] = []
    for operand in operands:
        own_reads.append((operand.offset, operand.size, operand.memory_access_insn))
    causes: list[StackSlotCopyProofKind8616] = []
    replacements: dict[str, str] = {}
    for operand in operands:
        kind, source = _prove_stack_slot_copy_8616(
            operand,
            fact.src_insn,
            tuple(own_reads),
            read.copies,
            inventory if isinstance(inventory, DirectStackWriteInventory8616) else None,
        )
        if kind is StackSlotCopyProofKind8616.PROVEN and isinstance(source, int):
            replacements[_stack_slot_fingerprint_from_slot_8616(operand.offset, operand.size)] = (
                _stack_slot_fingerprint_from_slot_8616(source, operand.size)
            )
        else:
            causes.append(kind)
    if not replacements:
        return frozenset(), tuple(causes)
    return _projected_reload_fingerprints_8616(expected, replacements, normalizer), tuple(causes)


@cython.ccall
def _jcc_evidence_matches_8616(
    vctx: _BranchValidationContext8616,
    jcc_addr: cython.longlong,
    fact: ConditionIR,
    candidate: object,
    views: _JccFingerprintViews8616,
    reload_fingerprints: frozenset[str],
    stack_copy_fingerprints: frozenset[str],
    chain_proven: cython.bint,
) -> cython.bint:
    """Decide whether any proven evidence class matches the surface."""
    precision_after: object
    precision_views: object
    precision_after = vctx.precision_after_by_jcc.get(jcc_addr, set())
    precision_views = vctx.precision_views_by_jcc.get(jcc_addr, set())
    precision_view_matches = bool(precision_views) and operator.eq(precision_views, {
        condition_precision_token_8616(
            condition_precision_view_fingerprint_8616(
                candidate, vctx.condition_fingerprint
            )
        )
    })
    fingerprint_matches = (
        views.actual in {views.expected, views.inverted}
        or views.inverted_actual in {views.expected, views.inverted}
        or views.semantic_view in {views.expected, views.inverted}
        or views.post_body in {views.expected, views.inverted}
        or views.actual in reload_fingerprints
        or views.actual in stack_copy_fingerprints
    )
    # Proven storage-view normalization must happen before compaction:
    # a digest cannot recover the original low/high-word expressions.
    precision_matches = (
        precision_view_matches
        or operator.eq(precision_after, {views.actual_precision})
        or operator.eq(precision_after, {condition_precision_token_8616(views.actual)})
    )
    return bool(
        fingerprint_matches
        or precision_matches
        or chain_proven
        or _proven_stored_call_return_condition_8616(vctx.codegen, fact, candidate)
    )


@cython.ccall
def _validate_jcc_surface_8616(
    vctx: _BranchValidationContext8616,
    jcc_addr: cython.longlong,
    candidates: list[object],
    facts: tuple[ConditionIR, ...],
) -> BranchConditionIssue8616 | None:
    """Validate one materialized surface; return its issue or ``None``."""
    expected_raw: object
    wide_verdict = validate_terminal_wide_condition_8616(
        vctx.codegen,
        vctx.root,
        candidates[0],
        vctx.facts_by_jcc,
    )
    if wide_verdict is TerminalWideValidation8616.PROVEN:
        return None
    if wide_verdict is not TerminalWideValidation8616.NOT_APPLICABLE:
        return BranchConditionIssue8616(
            BranchConditionIssueKind8616.WIDE_PROOF_MISMATCH,
            jcc_addr,
            actual=wide_verdict.value,
        )
    # Exact typed call-return proof does not depend on rendering its former
    # register carrier, which may no longer exist in the final C surface.
    proof_gate = _call_return_proof_gate_8616(vctx.codegen, facts[0], candidates[0])
    if proof_gate is CallReturnProofGate8616.PROVEN:
        return None
    expected_raw = vctx.condition_ir_fingerprint(facts[0])
    if expected_raw is None:
        # The typed fact has no fingerprint and the call-return proof refused:
        # name the gate so the opaque label carries its cause.
        return BranchConditionIssue8616(
            BranchConditionIssueKind8616.INVALID_FINGERPRINT,
            jcc_addr,
            cause=proof_gate,
            block_addr=facts[0].block_addr,
            producer_insn=facts[0].producer_insn,
            operand_bind_insn=facts[0].operand_bind_insn,
            register_inputs=_direct_register_names_8616(facts[0]),
        )
    views = _jcc_fingerprint_views_8616(vctx, facts[0], candidates[0], expected_raw)
    if (
        vctx.logical_reload_context is None
        and _condition_register_operands_8616(facts[0])
    ):
        vctx.logical_reload_context = _build_logical_reload_validation_context_8616(
            vctx.codegen
        )
    reload_fingerprints = _proven_logical_reload_condition_fingerprints_8616(
        vctx.codegen,
        facts[0],
        views.expected,
        vctx.condition_fingerprint_normalizer,
        vctx.logical_reload_context,
    )
    stack_copy_fingerprints, stack_copy_causes = _proven_stack_copy_condition_fingerprints_8616(
        vctx.codegen,
        facts[0],
        views.expected,
        vctx.condition_fingerprint_normalizer,
    )
    chain_validation = validate_complete_condition_chain_8616(
        candidates[0],
        root_jcc_addr=jcc_addr,
        facts_by_jcc=vctx.facts_by_jcc,
        actual_fingerprint=views.actual_precision,
        precision_candidates=frozenset(
            vctx.precision_after_by_jcc.get(jcc_addr, set())
        ),
    )
    if _jcc_evidence_matches_8616(
        vctx,
        jcc_addr,
        facts[0],
        candidates[0],
        views,
        reload_fingerprints,
        stack_copy_fingerprints,
        bool(chain_validation.proven),
    ):
        return None
    return BranchConditionIssue8616(
        BranchConditionIssueKind8616.PREDICATE_MISMATCH,
        jcc_addr,
        expected=views.expected,
        actual=views.actual,
        precision_candidates=tuple(
            sorted(vctx.precision_after_by_jcc.get(jcc_addr, set()))
        ),
        stack_copy_causes=stack_copy_causes,
    )


def validate_materialized_branch_conditions_8616(
    codegen: object,
    root: object,
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
    condition_fingerprint: Callable[[object], str],
    condition_ir_fingerprint: Callable[[ConditionIR], str | None],
    condition_fingerprint_normalizer: Callable[[str], str] | None = None,
) -> BranchConditionValidationReport8616:
    """Validate each Structuring-tagged predicate against one exact typed fact."""
    issue: object
    candidates: object
    jcc_addr: object
    surfaces = _materialized_conditions_8616(root, query_index)
    surfaces_by_jcc = _jcc_surface_groups_8616(surfaces)
    typed_conditions = _typed_conditions_8616(codegen)
    precision_after_by_jcc, precision_views_by_jcc = _precision_evidence_maps_8616(
        codegen
    )
    vctx = _BranchValidationContext8616(
        codegen=codegen,
        root=root,
        condition_fingerprint=condition_fingerprint,
        condition_ir_fingerprint=condition_ir_fingerprint,
        condition_fingerprint_normalizer=condition_fingerprint_normalizer,
        facts_by_jcc=_condition_fact_index_8616(typed_conditions),
        precision_after_by_jcc=precision_after_by_jcc,
        precision_views_by_jcc=precision_views_by_jcc,
    )

    classified_count = 0
    materialized_count = 0
    issues: list[BranchConditionIssue8616] = []
    for jcc_addr, candidates in sorted(surfaces_by_jcc.items()):
        classified_count += 1
        if len(candidates) != 1:
            issues.append(
                BranchConditionIssue8616(
                    BranchConditionIssueKind8616.DUPLICATE_SURFACE,
                    jcc_addr,
                    len(candidates),
                )
            )
            continue
        facts = tuple(vctx.facts_by_jcc.get(jcc_addr, {}).values())
        if not facts:
            issues.append(
                BranchConditionIssue8616(
                    BranchConditionIssueKind8616.MISSING_FACT,
                    jcc_addr,
                )
            )
            continue
        if len(facts) != 1:
            issues.append(
                BranchConditionIssue8616(
                    BranchConditionIssueKind8616.CONFLICTING_FACTS,
                    jcc_addr,
                    len(facts),
                )
            )
            continue
        issue = _validate_jcc_surface_8616(vctx, jcc_addr, candidates, facts)
        if issue is None:
            materialized_count += 1
        else:
            issues.append(issue)
    missing_keys = missing_required_condition_keys_8616(codegen, root, typed_conditions)
    issues.extend(
        BranchConditionIssue8616(
            BranchConditionIssueKind8616.MISSING_SURFACE, jcc_addr, block_addr=block_addr,
        )
        for jcc_addr, block_addr in iter(missing_keys)
    )
    return BranchConditionValidationReport8616(
        raw_fact_count=len(surfaces) + len(missing_keys),
        normalized_fact_count=len(surfaces_by_jcc) + len(missing_keys),
        classified_fact_count=classified_count + len(missing_keys),
        materialized_count=materialized_count,
        issues=tuple(issues),
    )
