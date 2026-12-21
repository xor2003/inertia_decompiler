# cython: language_level=3, infer_types=True
"""Function-entry fetch-domain proof for retained terminal jumps.

Layer: IR / control-domain evidence.
Responsibility: discharge the ``terminal_jump_selector_window_unproved``
obligation for a retained unconditional word-form near jump when a
function-entry theorem applies: the function root is the native fetch head,
a complete typed instruction/effect census covers every path from the root
to the transfer, every reachable successor edge stays inside the census —
an exterior edge means the claimed region is not closed and is retained as
typed PATH_INCOMPLETE — every reachable instruction preserves ``cs`` under
the authoritative scalar-effect owner (an unclassified effect is typed
UNKNOWN_EFFECT_ON_PATH, never guessed), the segment solver reproves CS
identity unchanged from the entry state at every reachable instruction, the
decoded transfer binds to the imported block-``next`` terminal's native
origin and to its symbolic operand — the operand must be the imported
``next`` temporary itself — and the decoded bytes are verified against a
bounded native re-lift of the transfer block under an explicit project
source authority: the re-lifted tail bytes must equal the supplied encoding
exactly, and the re-lifted ``next`` expression must read the same recorded
temporary. A caller-supplied tag, name, or copied provenance record cannot
repair tampered bytes, and an absent source authority refuses honestly
rather than trusting the decoded carrier. The decoded loader-linear
target is invariant across every selector capable of fetching both the root
and the jump. The final published edge set is revalidated end to end —
path closure plus segment solving — under the same deterministic term
budget before any admission stands. A function with no pending candidates
takes a constant-cost fast path with no census and no solver run. The
proof product carries a typed source binding — a canonical digest of the
exact function/block surface the proof consumed, including fields that
dataclass equality ignores (captured temporary identities, access
provenance) — and application consumes the typed ``IRFunctionArtifact``
being patched, so its own ``function_addr`` root is verified against the
recorded binding before any digest comparison: a proof applied to an
artifact whose root moved refuses with a typed ``STALE_INPUT``
non-result even when every block is byte-identical, and a same-address
or body-only match is not the proved input. The default
per-instruction all-selector gate stays in force; this module only
adds a separately proven, narrower fetch domain. A call or a ``PROVEN``
tag alone is never evidence; the segment solver is rerun on the same
artifact instead of trusting retained artifacts or serialized receipts.
Owns typed Value, Address, Condition, instruction facts, and lossless
normalization.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import builtins
import dataclasses
import hashlib
import operator
import typing
from collections.abc import Callable, Mapping
from dataclasses import field, replace
from enum import Enum, StrEnum
from typing import TYPE_CHECKING, Any, Protocol, cast

import cython
import pyvex
from angr.errors import SimEngineError, SimTranslationError
from pyvex.errors import PyVEXError

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.control_coordinates import ControlAddressDomain, ControlWidth
from inertia.frontend.x86_16.relative_control_edge import DecodedRelativeEdge

from .core import (
    IRBlock,
    IRFunctionArtifact,
    IRInstr,
    IRRefusal,
    IRValue,
    MemSpace,
    SegmentOrigin,
)
from .entry_domain_call_preservation import (
    EntryDomainCallPreservation8616,
)
from .entry_projection_mode import EntryProjectionMode8616
from .instruction_origin import IRInstructionOrigin8616
from .near_call_jump_scope import (
    NearCallJumpScope8616,
    authenticate_near_call_jump_scope_8616,
    near_call_scope_selector_domain_8616,
)
from .near_call_preservation import (
    ConditionalCalleeSelectorDomain8616,
    ConditionalNearCallPreservation8616,
    _conditional_callee_preserved_registers_8616,
    _step_selector_interval_8616,
)
from .scalar_instruction_effects import (
    ScalarInstructionEffectKind8616,
    scalar_instruction_effect_8616,
)
from .segment_state_solver import (
    SegmentStateSolution8616,
    solve_segment_state_8616,
)
from .segment_state_transfer import (
    SEGMENT_REGISTERS,
    InstructionStateKey,
    SegmentRegisterState,
)
from .source_graph_binding import canonical_source_graph_8616
from .vex_terminal_jump import (
    TerminalJumpEvidence8616,
    TerminalJumpRefusalReason8616,
)

Real16InvocationDomain8616 = typing.TypeVar("Real16InvocationDomain8616")

if TYPE_CHECKING:
    from .real16_invocation_domain import Real16InvocationDomain8616

__all__ = [
    "AdmittedScopedCallTarget8616",
    "AdmittedTerminalJump8616",
    "EntryJumpDomainApplication8616",
    "EntryJumpDomainApplicationStatus8616",
    "EntryJumpDomainBudget8616",
    "EntryJumpDomainLedgerEntry8616",
    "EntryJumpDomainProof8616",
    "EntryJumpDomainRefusal8616",
    "EntryJumpDomainSourceBinding8616",
    "EntryJumpDomainStage8616",
    "EntryJumpDomainStats8616",
    "PendingTerminalJump8616",
    "ScopedCallTargetStatus8616",
    "apply_entry_jump_domain_8616",
    "collect_pending_terminal_jumps_8616",
    "prove_entry_jump_domains_8616",
]

_CS_REGISTER_8616 = "cs"
_SELECTOR_MAX_8616 = 0xFFFF

# A block-terminal control sink recognized at this layer: its register
# effects leave the proof region entirely, so the effect owner is not asked
# to classify it. Every other terminal position must classify closed.
_SINK_TERMINAL_OPS_8616: frozenset[str] = frozenset({"RET"})


class EntryJumpDomainStage8616(StrEnum):
    """Five-stage evidence ledger for one entry-domain proof."""

    ENTRY = "entry"
    CENSUS = "census"
    PATH = "path"
    SEGMENT = "segment"
    TRANSFER = "transfer"


class EntryJumpDomainRefusal8616(StrEnum):
    """Typed reason the entry-domain proof cannot discharge a jump."""

    ENTRY_BLOCK_MISSING = "entry_jump_domain_entry_block_missing"
    ENTRY_FETCH_UNPROVED = "entry_jump_domain_entry_fetch_unproved"
    BLOCK_CENSUS_INCOMPLETE = "entry_jump_domain_block_census_incomplete"
    PATH_REFUSAL_PRESENT = "entry_jump_domain_path_refusal_present"
    PATH_INCOMPLETE = "entry_jump_domain_path_incomplete"
    OPAQUE_TERMINAL_ON_PATH = "entry_jump_domain_opaque_terminal_on_path"
    CALL_ON_PATH = "entry_jump_domain_call_on_path"
    CS_WRITE_INTERFERENCE = "entry_jump_domain_cs_write_interference"
    UNKNOWN_EFFECT_ON_PATH = "entry_jump_domain_unknown_effect_on_path"
    CS_IDENTITY_MISMATCH = "entry_jump_domain_cs_identity_mismatch"
    JOINT_WINDOW_UNPROVED = "entry_jump_domain_joint_window_unproved"
    TRANSFER_FACT_MISMATCH = "entry_jump_domain_transfer_fact_mismatch"
    NATIVE_SOURCE_UNPROVED = "entry_jump_domain_native_source_unproved"
    BUDGET_EXCEEDED = "entry_jump_domain_budget_exceeded"
    # The near-call scope's entry interval, body window and CALL domains
    # share no selector: the scoped proof has no premise to hold a transfer for.
    SCOPE_DOMAIN_EMPTY = "entry_jump_domain_scope_domain_empty"
    APPLICATION_INPUT_STALE = "entry_jump_domain_application_input_stale"


@dataclasses.dataclass(frozen=True, )
class EntryJumpDomainBudget8616:
    """Deterministic term budget; no wall-clock deadline, same input same cost."""

    max_terms: cython.longlong = 65536
    max_iterations: cython.longlong = 17


@dataclasses.dataclass(frozen=True, )
class EntryJumpDomainLedgerEntry8616:
    """One recorded fact consumed by the entry-domain proof."""

    stage: EntryJumpDomainStage8616
    fact: object
    detail: object

    def to_dict(self) -> dict[str, object]:
        """Serialize one ledger entry for diagnostics and workers."""
        return {
            "stage": self.stage.value,
            "fact": self.fact,
            "detail": self.detail,
        }


@dataclasses.dataclass(frozen=True, )
class PendingTerminalJump8616:
    """A retained terminal jump whose only open obligation is the window gate."""

    block_addr: cython.longlong
    decoded: DecodedRelativeEdge

    def to_dict(self) -> dict[str, object]:
        """Serialize the pending-jump identity for diagnostics."""
        return {
            "block_addr": self.block_addr,
            "head": self.decoded.head,
            "form": self.decoded.form.value,
            "encoding_digest": self.decoded.encoding_digest,
        }


@dataclasses.dataclass(frozen=True, )
class _ScopedCallDependency8616:
    """One conditional callsite proof consumed under an authenticated entry.

    A surrogate on the proof path may only read a conditional
    preservation record under a scope that reauthenticates against the
    record's required entry. The retained triple — callsite coordinate,
    the exact record object consumed, and the authenticated consuming
    entry — is what application replays: ``record.complete_for(scope)``
    re-runs both the scope check and the whole retained evidence chain,
    so a stale scope or revoked conditional chain revokes the admission
    that consumed it instead of silently persisting.
    """

    callsite_addr: cython.longlong
    record: EntryDomainCallPreservation8616 = field(compare=False)
    scope: Real16InvocationDomain8616 = field(compare=False)

    def to_dict(self) -> dict[str, object]:
        """Serialize the dependency for diagnostics; it is not fresh proof."""
        return {
            "callsite_addr": self.callsite_addr,
            "record": self.record.to_dict(),
            "scope": self.scope.to_dict(),
        }


@dataclasses.dataclass(frozen=True, )
class AdmittedTerminalJump8616:
    """A discharged terminal jump with its proven loader-linear target.

    ``invocation`` retains the complete source-bound caller-domain premise
    when the admission was discharged by one instead of the default joint
    fetch-window bound; it is excluded from equality because the domain
    record is an identity-anchored proof object, and it is replayed end to
    end at application revalidation. ``call_dependencies`` retains every
    conditional callsite proof the admitting view consumed under an
    authenticated entry — application revalidates each retained
    dependency under its recorded scope before any edge materializes.
    """

    block_addr: cython.longlong
    head: cython.longlong
    target: cython.longlong
    invocation: Real16InvocationDomain8616 | None = field(default=None, compare=False)
    invocation_scope: Real16InvocationDomain8616 | None = field(default=None, compare=False)
    near_call_scope: NearCallJumpScope8616 | None = field(default=None, compare=False)
    call_dependencies: object = field(
        default=(), compare=False
    )

    def to_dict(self) -> dict[str, object]:
        """Serialize the discharged edge for diagnostics and workers."""
        return {
            "block_addr": self.block_addr,
            "head": self.head,
            "target": self.target,
            "invocation": (
                None
                if self.invocation is None
                else self.invocation.to_dict()
            ),
            "invocation_scope": None if self.invocation_scope is None else self.invocation_scope.to_dict(),
            "near_call_scope": None if self.near_call_scope is None else self.near_call_scope.to_dict(),
            "call_dependencies": [
                dependency.to_dict()
                for dependency in iter(self.call_dependencies)
            ],
        }


@cython.ccall
def _canonical_source_8616(
    function_addr: cython.longlong, blocks: object,
) -> object:
    """Serialize the exact artifact surface a domain proof consumes.

    The canonical form is the interned node-table encoding owned by
    ``source_graph_binding``: every owned field — including the provenance
    fields dataclass equality is instructed to ignore, such as a value's
    captured ``source_tmp``/``memory_access_insn`` and a condition's
    ``width_bits`` — contributes to the shallow node record, so the
    canonical form distinguishes any changed opcode, operand, temporary
    identity, effect destination, refusal, successor set, or block
    membership/order. Shared expression DAG structure is emitted once and
    referenced by canonical node id, so structurally equal shared and
    deep-copied DAGs encode identically. Block order is significant:
    reordering the census changes the canonical form.
    """
    canonical: object = canonical_source_graph_8616(function_addr, blocks)
    return canonical


@cython.ccall
def _source_digest_8616(
    function_addr: cython.longlong, blocks: object,
) -> object:
    """Digest the canonical source surface for typed binding comparison."""
    return hashlib.sha256(
        _canonical_source_8616(function_addr, blocks).encode("utf-8")
    ).hexdigest()


@dataclasses.dataclass(frozen=True, )
class EntryJumpDomainSourceBinding8616:
    """Exact proved-input identity for one batch domain proof.

    ``digest`` is taken over the canonical form of ``function_addr`` and
    every consumed block; ``pending`` retains the exact projected
    candidates the proof classified, so application can also verify each
    admitted edge is backed by a recorded pending candidate. A proof
    applied to input that recomputes a different digest — changed opcode,
    operand, captured temporary, effect destination, block set, or
    successor edge — is stale evidence and must not materialize.
    """

    function_addr: cython.longlong
    block_count: cython.longlong
    digest: object
    pending: object

    def to_dict(self) -> dict[str, object]:
        """Serialize the binding for diagnostics; it is not fresh proof."""
        return {
            "function_addr": self.function_addr,
            "block_count": self.block_count,
            "digest": self.digest,
            "pending": [candidate.to_dict() for candidate in iter(self.pending)],
        }


@dataclasses.dataclass(frozen=True, )
class EntryJumpDomainStats8616:
    """Closed five-stage accounting for the batch domain proof."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong

    @property
    def closed(self) -> cython.bint:
        """Every classified candidate either materialized or was refused."""
        counts = (
            self.raw_fact_count,
            self.normalized_fact_count,
            self.classified_fact_count,
            self.materialized_count,
            self.failure_count,
        )
        if not all(type(count) is int and count >= 0 for count in iter(counts)):
            return False
        return bool(
            operator.eq(self.classified_fact_count, self.materialized_count + self.failure_count)
            and self.normalized_fact_count <= self.raw_fact_count
        )

    def to_dict(self) -> dict[str, cython.longlong]:
        """Serialize the evidence ledger for diagnostics and workers."""
        return {
            "raw_fact_count": self.raw_fact_count,
            "normalized_fact_count": self.normalized_fact_count,
            "classified_fact_count": self.classified_fact_count,
            "materialized_count": self.materialized_count,
            "failure_count": self.failure_count,
        }


@dataclasses.dataclass(frozen=True, )
class EntryJumpDomainProof8616:
    """Batch entry-domain proof product for one function's pending jumps.

    ``admitted`` maps each discharged jump head to its proven loader-linear
    target. ``refusals`` retains every candidate that could not be proved;
    a refusal here means the default per-instruction window gate remains in
    force for that jump, never that the jump was dropped.
    ``source_binding`` records the exact input surface the proof consumed;
    application is bound to it and refuses any other input as stale.
    ``call_preservations`` retains the exact source-bound callsite evidence
    the proof consulted so consumers can audit which calls were admitted
    onto the region and which kept their default refusal.
    """

    function_addr: cython.longlong
    source_binding: EntryJumpDomainSourceBinding8616
    admitted: object
    refusals: object
    ledger: object
    stats: EntryJumpDomainStats8616
    terms_consumed: cython.longlong
    iterations: cython.longlong
    call_preservations: tuple[EntryDomainCallPreservation8616, ...] = ()
    invocation_scope: Real16InvocationDomain8616 | None = field(default=None, compare=False)
    near_call_scope: NearCallJumpScope8616 | None = field(default=None, compare=False)

    def admitted_target_for(self, head: cython.longlong) -> int | None:
        """Return the proven target for one discharged jump head."""
        jump: object
        for jump in self.admitted:
            if operator.eq(jump.head, head):
                return jump.target
        return None

    def to_dict(self) -> dict[str, object]:
        """Serialize the proof product for diagnostics and workers."""
        return {
            "invocation_scope": None if self.invocation_scope is None else self.invocation_scope.to_dict(),
            "near_call_scope": None if self.near_call_scope is None else self.near_call_scope.to_dict(),
            "function_addr": self.function_addr,
            "source_binding": self.source_binding.to_dict(),
            "admitted": [jump.to_dict() for jump in iter(self.admitted)],
            "refusals": [refusal.to_dict() for refusal in iter(self.refusals)],
            "ledger": [entry.to_dict() for entry in iter(self.ledger)],
            "stats": self.stats.to_dict(),
            "terms_consumed": self.terms_consumed,
            "iterations": self.iterations,
            "call_preservations": [
                preservation.to_dict() for preservation in iter(self.call_preservations)
            ],
        }


class EntryJumpDomainApplicationStatus8616(StrEnum):
    """Typed discharge decision for one proof application."""

    APPLIED = "applied"
    EMPTY = "empty"
    STALE_INPUT = "stale_input"


class ScopedCallTargetStatus8616(StrEnum):
    """Call-only admission availability, separate from proved CFG edges."""

    NOT_REQUESTED = "not_requested"
    ADMITTED = "admitted"
    UNPROVED = "unproved"
    STALE_SOURCE = "stale_source"


@dataclasses.dataclass(frozen=True, )
class AdmittedScopedCallTarget8616:
    """Exact outgoing target under a discharged callsite selector obligation.

    Authority belongs to the source-bound application and identical entry
    scope. This proves no calling convention, callee termination or universal
    target. CFG blocks retain their original CALL operand.
    """

    block: IRBlock = field(compare=False)
    instruction: IRInstr = field(compare=False)
    scope: NearCallJumpScope8616 | Real16InvocationDomain8616 = field(compare=False)
    target: cython.longlong
    next_addr: cython.longlong

    def to_dict(self) -> dict[str, object]:
        """Expose the exact conditional callsite without erasing its premise."""
        return {"block_addr": self.block.addr, "callsite_addr": self.instruction.addr,
                "target": self.target, "next_addr": self.next_addr,
                "conditional_only": True}


@dataclasses.dataclass(frozen=True, )
class EntryJumpDomainApplication8616:
    """Typed result of applying one proof to a supplied block surface.

    ``APPLIED`` means the consuming artifact's own root equals the proved
    root, its blocks recomputed the proof's recorded source binding, and
    every admitted edge was materialized onto the returned blocks.
    ``EMPTY`` means the bound input carried no admitted edges; the input
    blocks are returned unchanged. ``STALE_INPUT`` is the typed
    non-result: the consuming root moved, the supplied surface is not the
    proved input, or an admitted edge lacks a recorded pending candidate —
    the input blocks are returned unmodified and ``refusals`` carries the
    typed ``APPLICATION_INPUT_STALE`` reason. No status ever clears a
    refusal or publishes an edge that the binding did not cover.
    """

    status: EntryJumpDomainApplicationStatus8616
    blocks: object
    applied: object
    refusals: object
    invocation_scope: Real16InvocationDomain8616 | None = field(default=None, compare=False)
    near_call_scope: NearCallJumpScope8616 | None = field(default=None, compare=False)

    call_targets: tuple[AdmittedScopedCallTarget8616, ...] = ()
    call_target_status: ScopedCallTargetStatus8616 = ScopedCallTargetStatus8616.UNPROVED
    call_target_stats: EntryJumpDomainStats8616 = field(
        default_factory=lambda: EntryJumpDomainStats8616(0, 0, 0, 0, 0),
    )

    def to_dict(self) -> dict[str, object]:
        """Serialize the discharge decision for diagnostics and workers."""
        return {
            "invocation_scope": None if self.invocation_scope is None else self.invocation_scope.to_dict(),
            "near_call_scope": None if self.near_call_scope is None else self.near_call_scope.to_dict(),
            "status": self.status.value,
            "call_targets": [call.to_dict() for call in iter(self.call_targets)],
            "call_target_status": self.call_target_status.value,
            "call_target_stats": self.call_target_stats.to_dict(),
            "applied": [jump.to_dict() for jump in iter(self.applied)],
            "refusals": [refusal.to_dict() for refusal in iter(self.refusals)],
        }


@cython.ccall
def collect_pending_terminal_jumps_8616(
    evidence_by_block: Mapping[cython.longlong, TerminalJumpEvidence8616],
) -> object:
    """Project retained evidence into domain-proof candidates.

    Only a retained, decoded, unconditional jump whose sole open obligation
    is ``SELECTOR_WINDOW_UNPROVED`` is a candidate; every other failure
    keeps its default refusal and never reaches this proof.
    """
    block_addr: object
    evidence: object
    pending: dict[cython.longlong, PendingTerminalJump8616] = {}
    for block_addr, evidence in sorted(tuple(evidence_by_block.items())):
        if (
            evidence.retain
            and evidence.decoded is not None
            and evidence.failure
            is TerminalJumpRefusalReason8616.SELECTOR_WINDOW_UNPROVED
        ):
            pending[block_addr] = PendingTerminalJump8616(
                block_addr=block_addr, decoded=evidence.decoded,
            )
    return pending


@cython.ccall
def _instruction_state_key_8616(
    block_addr: cython.longlong, index: cython.longlong, instr: IRInstr,
) -> InstructionStateKey:
    """Reproduce the solver's exact per-instruction state key."""
    return instr.addr if isinstance(instr.addr, int) else (block_addr, index)


@cython.ccall
def _writes_cs_8616(instr: IRInstr) -> cython.bint:
    """Detect an explicit typed CS write in one IR instruction."""
    return (
        instr.op != "CALL"
        and isinstance(instr.dst, IRValue)
        and instr.dst.space is MemSpace.REG
        and operator.eq(instr.dst.name, _CS_REGISTER_8616)
    )


@cython.ccall
def _word_jump_form_8616(decoded: DecodedRelativeEdge) -> cython.bint:
    """Accept only unconditional word-width jumps, derived from owned facts.

    The self-validating decode already fixes form, operand width, and
    conditionality from the retained bytes, so the accepted domain follows
    from those typed properties — an unconditional, non-call, word-width
    edge is exactly a 16-bit near jump. No opcode or form list is
    duplicated here.
    """
    return (
        decoded.width is ControlWidth.WORD
        and not decoded.is_conditional
        and not decoded.is_call
    )


class _NativeReliftBlock8616(Protocol):
    """Minimal angr block surface consumed by the bounded native re-lift."""

    addr: object
    size: object
    bytes: object
    vex: object


class _NativeReliftFactory8616(Protocol):
    """Minimal angr factory surface consumed by the bounded native re-lift."""

    block: Callable[..., object]


class _NativeReliftProject8616(Protocol):
    """Minimal angr project surface: arch domain plus the block factory."""

    arch: object
    factory: _NativeReliftFactory8616


@dataclasses.dataclass(frozen=True, )
class _NativeRelift8616:
    """Bounded native re-lift result: lifted block surface or typed failure."""

    lifted: object | None
    failure: object


_MAX_NATIVE_RELIFT_BYTES_8616 = 4096


@cython.ccall
def _external_int_8616(value: object) -> cython.longlong:
    """Coerce external pyvex/angr integer-like values without owning them."""
    return int(cast(Any, value))


@cython.ccall
def _native_source_available_8616(project: object) -> cython.bint:
    """The source authority must be an x86-16 loader-linear angr project."""
    if project is None:
        return False
    try:
        arch = cast(_NativeReliftProject8616, project).arch
        factory = cast(_NativeReliftProject8616, project).factory
        native_block_lifter = factory.block
    except AttributeError:
        return False
    return bool(
        isinstance(arch, Arch86_16)
        and arch.control_address_domain is ControlAddressDomain.LOADER_LINEAR
        and callable(native_block_lifter)
    )


@cython.ccall
def _block_next_origin_8616(
    terminal: IRInstr, block_addr: cython.longlong,
) -> IRInstructionOrigin8616 | None:
    """Return the terminal's recorded block-``next`` provenance, or refuse it.

    The retained terminal must carry its own native provenance: recorded at
    the pyvex boundary as this block's ``next`` expression reading a real
    temporary at a real statement position. A caller-supplied evidence tag
    is never the association.
    """
    origin = terminal.origin
    if not (
        isinstance(origin, IRInstructionOrigin8616)
        and operator.eq(origin.block_addr, block_addr)
        and origin.is_block_next
        and type(origin.block_next_tmp) is int
        and type(origin.statement_index) is int
    ):
        return None
    return origin


@cython.ccall
def _transfer_operand_bound_8616(
    terminal: IRInstr,
    origin: IRInstructionOrigin8616,
    decoded: DecodedRelativeEdge,
) -> cython.bint:
    """Bind the terminal operand to the imported ``next`` expression.

    The operand must be exactly the imported ``next`` expression — a
    temporary-typed value whose recorded source temporary is the very
    temporary ``next`` reads — or the loader-linear constant this proof
    itself publishes, which can only appear when the same decoded edge was
    already discharged. Anything else means the decoded carrier is not the
    operand the importer produced for these bytes.
    """
    if len(terminal.args) != 1 or not isinstance(terminal.args[0], IRValue):
        return False
    operand = terminal.args[0]
    if operand.space is MemSpace.TMP:
        return bool(
            type(operand.source_tmp) is int
            and operator.eq(operand.source_tmp, origin.block_next_tmp)
        )
    return bool(
        operand.space is MemSpace.CONST
        and type(operand.const) is int
        and operator.eq(operand.const, decoded.next_head + decoded.displacement)
    )


def _segment_solve_terms_8616(blocks: object) -> cython.longlong:
    """Deterministic term charge for one segment-solver run.

    The solver's internal counter is not observable here, so each run is
    charged a census-shaped bound over the exact patched blocks it
    consumes. Same input always costs the same terms; a budget too small
    to afford the run refuses instead of silently skipping revalidation.
    """
    return sum(1 + len(block.instrs) for block in iter(blocks))


@cython.ccall
def _joint_fetch_window_8616(
    heads: object,
) -> tuple[cython.longlong, cython.longlong] | None:
    """Intersect the selector fetch windows of the given loader-linear byte positions.

    A selector ``s`` can fetch loader-linear ``h`` only when
    ``(s << 4) <= h <= (s << 4) + 0xFFFF``. The joint window is the
    intersection over every proof-relevant head; an empty intersection means
    no single selector fetches the root and the complete transfer.
    """
    head: object
    minimum: cython.longlong = 0
    maximum: cython.longlong = _SELECTOR_MAX_8616
    for head in heads:
        lo = (head - _SELECTOR_MAX_8616 + 0xF) // 0x10
        hi = head // 0x10
        minimum = max(minimum, lo, 0)
        maximum = min(maximum, hi, _SELECTOR_MAX_8616)
    if minimum > maximum:
        return None
    return minimum, maximum


@cython.ccall
def _window_invariant_target_8616(
    decoded: DecodedRelativeEdge, root: cython.longlong,
) -> int | None:
    """Prove the decoded linear target under the joint fetch window.

    The runtime taken destination under selector ``s`` is
    ``(s << 4) + ((head - (s << 4) + size + disp) mod 2^16)``; it equals the
    decoded loader-linear target ``next_head + disp`` for every ``s`` in the
    joint root/jump window exactly when the target lies inside that window's
    common reachable band. This is the closed-form content of the verified
    parent-jump entry theorem, evaluated without trusting any receipt.
    """
    window: object
    # The IR admission authenticates the complete native instruction. The
    # selector must fetch every byte through its last displacement byte.
    # The next IP itself may wrap, so never require fetching next_head.
    window = _joint_fetch_window_8616((root, decoded.head, decoded.next_head - 1))
    if window is None:
        return None
    target: cython.longlong = decoded.next_head + decoded.displacement
    minimum, maximum = window
    if (maximum << 4) <= target <= (minimum << 4) + _SELECTOR_MAX_8616:
        return target
    return None


@cython.ccall
def _scoped_window_invariant_target_8616(
    decoded: DecodedRelativeEdge, root: cython.longlong,
    scope: NearCallJumpScope8616,
) -> int | None:
    """Prove the decoded linear target across a near-call scope's selector domain.

    A scoped proof's premise is the selectors the scope proves its function
    for, and no others: each fetches the entry and the whole decoded body.
    The transfer must reach its decoded target for every selector of that
    domain; a selector that merely fetches the transfer but lies outside the
    domain is not this proof's concern. The destination condition is the one
    in ``_window_invariant_target_8616``, required of the domain's ends.
    ``None`` when the scope proves no selector, when its domain holds a
    selector that cannot fetch the complete transfer, or when the decoded
    target is out of one selector's reach.
    """
    domain = near_call_scope_selector_domain_8616(scope)
    if domain is None:
        return None
    fetch = _joint_fetch_window_8616((root, decoded.head, decoded.next_head - 1))
    if fetch is None:
        return None
    fetch_low, fetch_high = fetch
    target: cython.longlong = decoded.next_head + decoded.displacement
    lowest = (max(0, target - _SELECTOR_MAX_8616) + 0xF) >> 4
    if (
        domain.selector_low < fetch_low
        or domain.selector_high > fetch_high
        or domain.selector_low < lowest
        or domain.selector_high > (target >> 4)
    ):
        return None
    return target


@cython.cclass
class _Ledger8616:
    """Mutable accumulation surface closed into the frozen proof product."""
    entries = cython.declare(list, visibility = "public")

    def __init__(self) -> None:
        self.entries: list[EntryJumpDomainLedgerEntry8616] = []

    @cython.ccall
    def record(
        self, stage: EntryJumpDomainStage8616, fact: object, detail: object,
    ) -> None:
        """Append one typed fact to the five-stage ledger."""
        self.entries.append(
            EntryJumpDomainLedgerEntry8616(stage=stage, fact=fact, detail=detail)
        )


@cython.cclass
class _Budget8616:
    """Deterministic decreasing term counter."""
    consumed = cython.declare(object, visibility = "public")
    remaining = cython.declare(object, visibility = "public")

    def __init__(self, budget: EntryJumpDomainBudget8616) -> None:
        self.remaining = budget.max_terms
        self.consumed = 0

    @cython.ccall
    def consume(self, terms: cython.longlong) -> cython.bint:
        """Consume terms; False means the deterministic budget ran out."""
        if self.remaining < terms:
            return False
        self.remaining -= terms
        self.consumed += terms
        return True


def _patched_blocks_8616(
    blocks: object, admitted: Mapping[cython.longlong, cython.longlong],
) -> object:
    """Project admitted jump edges into block successor sets for re-solving."""
    if not admitted:
        return blocks
    return tuple(
        IRBlock(
            addr=block.addr,
            instrs=block.instrs,
            refusals=block.refusals,
            successor_addrs=tuple(sorted(
                set(block.successor_addrs) | {admitted[block.addr]}
            )) if block.addr in admitted else block.successor_addrs,
        )
        for block in iter(blocks)
    )


@dataclasses.dataclass(frozen=True, )
class _ReachableRegion8616:
    """Typed reachability over the census: members plus exterior edges.

    ``exterior`` retains each ``(block_addr, successor)`` edge whose
    successor is not enumerated in the census. An exterior edge means the
    claimed reachable region is not closed, so it is surfaced for a typed
    PATH_INCOMPLETE refusal instead of being silently ignored.
    """

    reachable: object
    exterior: object


@cython.ccall
def _reachable_blocks_8616(
    blocks_by_addr: Mapping[cython.longlong, IRBlock], entry: cython.longlong,
) -> _ReachableRegion8616 | None:
    """Walk typed in-function successor edges from the entry block.

    ``None`` is returned only when the entry coordinate itself is absent
    from the census, which cannot happen after the entry gate. Successors
    outside the census are never followed, but they are retained as
    exterior edges — the theorem quantifies over a closed region, so an
    edge leaving the enumeration is proof debt, not a legitimate exit.
    """
    addr: object
    block: object
    succ: object
    reachable: set[cython.longlong] = set()
    exterior: set[tuple[cython.longlong, cython.longlong]] = set()
    work = [entry]
    while work:
        addr = work.pop()
        if addr in reachable:
            continue
        block = blocks_by_addr.get(addr)
        if block is None:
            return None
        reachable.add(addr)
        for succ in block.successor_addrs:
            if succ in blocks_by_addr:
                if succ not in reachable:
                    work.append(succ)
            else:
                exterior.add((addr, succ))
    return _ReachableRegion8616(
        frozenset(reachable), tuple(sorted(exterior)),
    )


@cython.ccall
def _block_refusal_8616(
    block: IRBlock, addr: cython.longlong,
) -> object:
    """Refuse when a reachable block carries any non-pending refusal."""
    refusal: object
    for refusal in block.refusals:
        if (
            operator.ne(refusal.kind, TerminalJumpRefusalReason8616.SELECTOR_WINDOW_UNPROVED.value)
            or operator.ne(refusal.block_addr, addr)
        ):
            return (
                EntryJumpDomainRefusal8616.PATH_REFUSAL_PRESENT,
                f"reachable block 0x{addr:x} carries refusal {refusal.kind}",
            )
    return None


@cython.ccall
def _effect_gate_8616(
    instr: IRInstr,
) -> object:
    """Consume the authoritative scalar-effect owner's UNKNOWN closure."""
    if (
        scalar_instruction_effect_8616(instr).kind
        is ScalarInstructionEffectKind8616.UNKNOWN
    ):
        return (
            EntryJumpDomainRefusal8616.UNKNOWN_EFFECT_ON_PATH,
            f"reachable instruction {instr.addr:#x} has unclassified "
            "register effects",
        )
    return None


@cython.ccall
def _instruction_gate_8616(
    block: IRBlock,
    addr: cython.longlong,
    is_terminal: cython.bint,
    instr: IRInstr,
    transfer_blocks: object,
) -> object:
    """Gate one reachable instruction for the entry-domain theorem.

    A call lacks a bound CS-preservation record and an explicit typed
    ``cs`` destination is interference, whatever the position. Two
    terminal positions are exempt from the effect check only: a recognized
    sink whose effects leave the region, and a domain-proof transfer site
    whose operand stays symbolic until the TRANSFER stage discharges it.
    A successor-less non-sink terminal is an opaque end of the region.
    """
    if instr.op == "CALL":
        return (
            EntryJumpDomainRefusal8616.CALL_ON_PATH,
            f"reachable call at {instr.addr:#x} lacks a bound "
            "preservation proof",
        )
    if _writes_cs_8616(instr):
        return (
            EntryJumpDomainRefusal8616.CS_WRITE_INTERFERENCE,
            f"reachable instruction {instr.addr:#x} writes cs",
        )
    if not is_terminal:
        return _effect_gate_8616(instr)
    if addr in transfer_blocks:
        return None
    if not block.successor_addrs:
        if instr.op in _SINK_TERMINAL_OPS_8616:
            return None
        return (
            EntryJumpDomainRefusal8616.OPAQUE_TERMINAL_ON_PATH,
            f"reachable block 0x{addr:x} ends in opaque terminal "
            f"{instr.op}",
        )
    return _effect_gate_8616(instr)


@cython.ccall
def _transfer_unbound_8616(
    terminal: IRInstr, decoded: DecodedRelativeEdge,
    origin: IRInstructionOrigin8616,
) -> cython.bint:
    """Return whether a decoded transfer does not bind to a block's terminal JMP."""
    return bool(
        terminal.op != "JMP"
        or operator.ne(terminal.addr, decoded.head)
        or not _word_jump_form_8616(decoded)
        or not _transfer_operand_bound_8616(terminal, origin, decoded)
    )


@cython.cclass
class _ProofRun8616:
    """Mutable proof session accumulating ledger, refusals, and admissions.

    The run owns the deterministic term budget, the five-stage ledger, and
    the fixpoint state; each stage method either records typed evidence or
    extends the refusal set, never mutating the consumed artifact.
    """
    _defer_near_call_final_seal = cython.declare(object, visibility = "public")
    admitted = cython.declare(dict, visibility = "public")
    admitted_invocations = cython.declare(dict, visibility = "public")
    artifact = cython.declare(object, visibility = "public")
    binding = cython.declare(object, visibility = "public")
    block_targets = cython.declare(dict, visibility = "public")
    bound_callsites = cython.declare(set, visibility = "public")
    budget = cython.declare(object, visibility = "public")
    call_dependencies = cython.declare(dict, visibility = "public")
    call_preservations = cython.declare(object, visibility = "public")
    exhausted = cython.declare(cython.bint, visibility = "public")
    invocation_resolver = cython.declare(object, visibility = "public")
    invocation_scope = cython.declare(object, visibility = "public")
    iterations = cython.declare(cython.longlong, visibility = "public")
    ledger = cython.declare(object, visibility = "public")
    near_call_scope = cython.declare(object, visibility = "public")
    normalized = cython.declare(object, visibility = "public")
    offered_invocation_scope = cython.declare(object, visibility = "public")
    pending = cython.declare(dict, visibility = "public")
    project = cython.declare(object, visibility = "public")
    raw_count = cython.declare(object, visibility = "public")
    refusals = cython.declare(list, visibility = "public")
    terms = cython.declare(object, visibility = "public")

    def __init__(
        self,
        artifact: IRFunctionArtifact,
        pending: Mapping[cython.longlong, PendingTerminalJump8616],
        raw_count: cython.longlong,
        normalized: cython.longlong,
        project: object | None,
        binding: EntryJumpDomainSourceBinding8616,
        budget: EntryJumpDomainBudget8616,
        call_preservations: object = (),
        invocation_resolver: Callable[
            [int], Real16InvocationDomain8616 | None
        ] | None = None,
        near_call_scope: NearCallJumpScope8616 | None = None,
        defer_near_call_final_seal: cython.bint = False,
        offered_invocation_scope: Real16InvocationDomain8616 | None = None,
    ) -> None:
        self.near_call_scope = near_call_scope
        self._defer_near_call_final_seal = defer_near_call_final_seal
        self.artifact = artifact
        self.pending = dict(pending)
        self.call_preservations = call_preservations
        self.invocation_resolver = invocation_resolver
        self.offered_invocation_scope = offered_invocation_scope
        self.project = project
        self.binding = binding
        self.raw_count = raw_count
        self.normalized = normalized
        self.budget = budget
        self.terms = _Budget8616(budget)
        self.ledger = _Ledger8616()
        self.refusals: list[IRRefusal] = []
        self.admitted: dict[cython.longlong, cython.longlong] = {}
        self.block_targets: dict[cython.longlong, cython.longlong] = {}
        self.admitted_invocations: dict[cython.longlong, Real16InvocationDomain8616] = {}
        self.call_dependencies: dict[cython.longlong, _ScopedCallDependency8616] = {}
        self.invocation_scope: Real16InvocationDomain8616 | None = offered_invocation_scope
        self.iterations = 0
        self.exhausted = False
        self.bound_callsites: set[cython.longlong] = set()

    @cython.ccall
    def refuse(
        self,
        candidate: object,
        reason: EntryJumpDomainRefusal8616,
        detail: object,
        block_addr: int | None,
    ) -> None:
        """Record one typed refusal and its ledger fact."""
        self.refusals.append(IRRefusal(reason.value, detail, block_addr))
        if candidate is not None:
            self.ledger.record(
                EntryJumpDomainStage8616.TRANSFER,
                "refused",
                f"{reason.value}: {detail}",
            )

    @cython.ccall
    def refuse_all(
        self,
        candidates: Mapping[cython.longlong, PendingTerminalJump8616],
        reason: EntryJumpDomainRefusal8616,
        detail: object,
    ) -> None:
        """Refuse every still-open candidate with the same typed reason."""
        candidate: object
        for candidate in candidates.values():
            self.refuse(candidate, reason, detail, candidate.block_addr)

    @cython.ccall
    def stage_entry(self) -> cython.bint:
        """Stage ENTRY: the root must be a decoded, aligned entry block."""
        entry_block: object
        blocks_by_addr = {block.addr: block for block in iter(self.artifact.blocks)}
        entry_block = blocks_by_addr.get(self.artifact.function_addr)
        if (
            entry_block is None
            or not entry_block.instrs
            or operator.ne(entry_block.instrs[0].addr, self.artifact.function_addr)
        ):
            self.ledger.record(
                EntryJumpDomainStage8616.ENTRY,
                "refused",
                "function root is not a decoded block head",
            )
            self.refuse_all(
                self.pending,
                EntryJumpDomainRefusal8616.ENTRY_BLOCK_MISSING,
                "function entry block is missing, empty, or misaligned",
            )
            return False
        self.ledger.record(
            EntryJumpDomainStage8616.ENTRY,
            "root_fetch",
            f"entry block decodes at native root 0x{self.artifact.function_addr:x}",
        )
        return True

    @cython.ccall
    def stage_census(self) -> cython.bint:
        """Stage CENSUS: every block needs a complete typed instruction stream."""
        block: object
        index: object
        instr: object
        census_failure = False
        for block in self.artifact.blocks:
            if not self.terms.consume(1 + len(block.instrs)):
                census_failure = True
                break
            if not block.instrs:
                census_failure = True
                self.ledger.record(
                    EntryJumpDomainStage8616.CENSUS,
                    "refused",
                    f"block 0x{block.addr:x} has no typed instructions",
                )
                continue
            for index, instr in enumerate(block.instrs):
                if not isinstance(instr.addr, int):
                    census_failure = True
                    self.ledger.record(
                        EntryJumpDomainStage8616.CENSUS,
                        "refused",
                        f"block 0x{block.addr:x} instruction {index} lacks an address",
                    )
        if census_failure:
            self.refuse_all(
                self.pending,
                EntryJumpDomainRefusal8616.BLOCK_CENSUS_INCOMPLETE,
                "reachable instruction census is incomplete or budget-exceeded",
            )
            return False
        self.ledger.record(
            EntryJumpDomainStage8616.CENSUS,
            "complete",
            f"{len(self.artifact.blocks)} blocks fully enumerated",
        )
        return True

    @cython.ccall
    def path_interference(
        self,
        blocks_by_addr: Mapping[cython.longlong, IRBlock],
        region: object,
        transfer_blocks: object,
    ) -> object:
        """Stage PATH: classify reachable control and scan for interference.

        The reachable region must be closed: an exterior successor edge is
        typed PATH_INCOMPLETE. Every reachable instruction must preserve
        ``cs`` under the authoritative scalar-effect owner — a call lacks a
        bound preservation record, an explicit typed ``cs`` destination is
        interference, and an effect the owner cannot close is unclassified
        proof debt, never assumed benign.
        """
        failure: object
        addr: object
        if region is None:
            return (
                EntryJumpDomainRefusal8616.PATH_INCOMPLETE,
                "the entry block itself is missing from the census",
            )
        if region.exterior:
            source, target = region.exterior[0]
            return (
                EntryJumpDomainRefusal8616.PATH_INCOMPLETE,
                f"reachable block 0x{source:x} lists successor "
                f"0x{target:x} outside the census",
            )
        for addr in sorted(region.reachable):
            block = blocks_by_addr[addr]
            if not self.terms.consume(1):
                return (
                    EntryJumpDomainRefusal8616.BUDGET_EXCEEDED,
                    "block scan budget exhausted",
                )
            failure = _block_refusal_8616(block, addr)
            if failure is not None:
                return failure
            failure = self._instruction_effects_8616(
                block, addr, transfer_blocks,
            )
            if failure is not None:
                return failure
        return None

    @cython.ccall
    def _instruction_effects_8616(
        self,
        block: IRBlock,
        addr: cython.longlong,
        transfer_blocks: object,
    ) -> object:
        """Scan one reachable block's instructions for interference."""
        failure: object
        index: object
        instr: object
        for index, instr in enumerate(block.instrs):
            if not self.terms.consume(1):
                return (
                    EntryJumpDomainRefusal8616.BUDGET_EXCEEDED,
                    "instruction scan budget exhausted",
                )
            failure = _instruction_gate_8616(
                block, addr, operator.eq(index, len(block.instrs) - 1), instr,
                transfer_blocks,
            )
            if failure is not None:
                return failure
        return None

    @cython.ccall
    def entry_cs_state(
        self, patched_blocks: object,
    ) -> tuple[SegmentStateSolution8616 | None, SegmentRegisterState | None]:
        """Stage SEGMENT: rerun the solver on this exact artifact.

        Each run is charged the census-shaped term bound first; a run the
        remaining budget cannot afford is not performed and flags the run
        as exhausted instead of producing unbudgeted evidence.
        """
        entry_cs: object
        if not self.terms.consume(_segment_solve_terms_8616(patched_blocks)):
            self.exhausted = True
            return None, None
        patched_artifact = IRFunctionArtifact(
            function_addr=self.artifact.function_addr,
            blocks=patched_blocks,
            source_revision=self.artifact.source_revision,
        )
        solution = solve_segment_state_8616(patched_artifact, None, ())
        entry_cs = solution.entry_states.get(
            self.artifact.function_addr, {},
        ).get(_CS_REGISTER_8616)
        return solution, entry_cs

    @cython.ccall
    def cs_invariant(
        self,
        solution: SegmentStateSolution8616,
        blocks_by_addr: Mapping[cython.longlong, IRBlock],
        reachable: object,
        entry_cs: SegmentRegisterState,
    ) -> cython.bint:
        """Require the entry CS identity at every reachable instruction."""
        state: object
        addr: object
        index: object
        instr: object
        for addr in sorted(reachable):
            scan_block = blocks_by_addr[addr]
            for index, instr in enumerate(scan_block.instrs):
                state = solution.instruction_entry_states.get(
                    _instruction_state_key_8616(addr, index, instr), {},
                ).get(_CS_REGISTER_8616)
                if state is None or operator.ne(state, entry_cs):
                    return False
        return True

    @cython.ccall
    def _consuming_scope_8616(
        self, callsite_addr: cython.longlong, required: Real16InvocationDomain8616,
    ) -> Real16InvocationDomain8616 | None:
        """Resolve the authenticated consuming entry for one conditional record.

        An explicitly offered root is independent consuming evidence, not a
        request to reconstruct the same entry at each callsite. Authenticate
        it against the record's required entry before consuming any effects.
        Without an offered root, retain the callsite resolver route. Missing
        or foreign evidence keeps the call's default refusal.
        """
        resolver: object
        scope: object
        if self.project is None:
            return None
        scope = self.offered_invocation_scope
        if scope is None:
            resolver = self.invocation_resolver
            if resolver is None:
                return None
            scope = resolver(callsite_addr)
        from .real16_invocation_domain import (
            Real16InvocationDomain8616,
            same_real16_entry_scope_8616,
        )

        if type(scope) is not Real16InvocationDomain8616:
            return None
        if not same_real16_entry_scope_8616(scope, required):
            return None
        if self.invocation_scope is None:
            self.invocation_scope = scope
        elif scope is not self.invocation_scope and not same_real16_entry_scope_8616(
            scope, self.invocation_scope,
        ):
            return None
        return self.invocation_scope

    def _call_substitutes_8616(
        self, original_block: IRBlock, instr: IRInstr,
        selector_admissions: object = None,
    ) -> object:
        """Model one bound CS-preserving CALL as its proved segment writes.

        Only a complete per-callsite preservation proof bound to the
        identical in-flight block and instruction objects may replace the
        call; every other call keeps its instruction so the default
        CALL_ON_PATH refusal still applies. Conditional records — proofs
        whose Semantics binding consumed an invocation-local premise —
        are read only under an authenticated consuming entry, and every
        such consumption is retained on the run so the admission
        revalidates it at application time. The surrogate writes model
        exactly the proved boundary effect — one unknown-provenance write
        for each segment register the callee closure does not preserve —
        never widening what the callee evidence admitted. When the callee
        preserves every segment register the single fallback write to the
        unobserved ``ax`` keeps the typed instruction stream nonempty and
        mirrors the call boundary's general-register drop.
        """
        required: object
        scope: object
        if self.near_call_scope is not None:
            return self._conditional_call_substitutes_8616(original_block, instr)
        candidates = tuple(
            proof
            for proof in iter(self.call_preservations)
            if proof.block is original_block and proof.instruction is instr
        )
        if len(candidates) != 1 or not self.terms.consume(1):
            return (instr,)
        proof = candidates[0]
        required = proof.required_scope
        scope = None
        if proof.selector_projection is not None:
            scope = self.invocation_scope
        elif required is not None:
            scope = self._consuming_scope_8616(
                instr.addr if type(instr.addr) is int else -1, required,
            )
            if scope is None:
                return (instr,)
        if proof.selector_projection is not None and selector_admissions is not None:
            preserved = (frozenset({"cs"}) if any(proof is item for item in iter(selector_admissions))
                         else frozenset())
        else:
            preserved = _call_preserved_registers_8616(proof, scope)
        if _CS_REGISTER_8616 not in preserved:
            return (instr,)
        if scope is not None and type(instr.addr) is int:
            self.call_dependencies.setdefault(
                instr.addr,
                _ScopedCallDependency8616(
                    callsite_addr=instr.addr, record=proof, scope=scope,
                ),
            )
        if instr.addr is not None and instr.addr not in self.bound_callsites:
            self.bound_callsites.add(instr.addr)
            target_addr = proof.target_addr
            self.ledger.record(
                EntryJumpDomainStage8616.PATH,
                "call_bound",
                f"call at {instr.addr:#x} carries bound cs-preserving "
                "callee evidence"
                + ("" if type(target_addr) is not int else f" targeting {target_addr:#x}"),
            )
        return self._segment_surrogates_8616(instr, preserved)

    def _conditional_call_substitutes_8616(
        self, original_block: IRBlock, instr: IRInstr,
    ) -> object:
        """Project an authenticated conditional step under this run's entry."""
        callee: object
        if self.near_call_scope is None:
            return (instr,)
        matches = tuple(
            step for step in iter(self.near_call_scope.preservations)
            if step.theorem is not None
            and step.theorem.block is original_block
            and step.theorem.instruction is instr
        )
        if len(matches) != 1 or not self.terms.consume(1):
            return (instr,)
        callee = matches[0].callee
        if callee is None:
            return (instr,)
        preserved = frozenset(_conditional_callee_preserved_registers_8616(callee))
        if "cs" not in preserved:
            return (instr,)
        return self._segment_surrogates_8616(instr, preserved)

    def _segment_surrogates_8616(
        self, instr: IRInstr, preserved: object,
    ) -> object:
        """Project only authenticated segment preservation into the solver view."""
        surrogates = tuple(
            IRInstr(
                "MOV",
                IRValue(MemSpace.REG, name=register, size=2),
                (IRValue(MemSpace.UNKNOWN, size=2),),
                size=2,
                addr=instr.addr,
            )
            for register in iter(SEGMENT_REGISTERS)
            if register not in preserved
        )
        if not surrogates:
            surrogates = (
                IRInstr(
                    "MOV",
                    IRValue(MemSpace.REG, name="ax", size=2),
                    (IRValue(MemSpace.UNKNOWN, size=2),),
                    size=2,
                    addr=instr.addr,
                ),
            )
        return surrogates

    def _call_preservation_view_8616(
        self, blocks: object, *, propose_selectors: cython.bint = False,
    ) -> object:
        """Build solver proposals or consume selector CALLs in one final batch.

        The admitted originals exist only during this synchronous view build;
        a later proof application consumes its own fresh selector batch.
        Fixpoint selector substitutions are proposals only: they create no
        call dependency or call-bound ledger entry. Reverify must authenticate
        every selector record and solve the final graph before publication.
        """
        block: object
        instr: object
        original: object
        if not self.call_preservations and self.near_call_scope is None:
            return blocks
        selectors = tuple(record for record in iter(self.call_preservations)
                          if record.selector_projection is not None)
        view: list[IRBlock] = []
        for original, block in zip(self.artifact.blocks, blocks, strict=True):
            instrs: list[IRInstr] = []
            for instr in block.instrs:
                if instr.op != "CALL" or any(
                    record.block is original and record.instruction is instr for record in iter(selectors)
                ):
                    instrs.append(instr)
                else:
                    instrs.extend(self._call_substitutes_8616(original, instr))
            view.append(replace(block, instrs=tuple(instrs)))
        admitted = (() if propose_selectors else
                    _selector_call_batch_8616(selectors, self.invocation_scope))
        result: list[IRBlock] = []
        for original, block in zip(self.artifact.blocks, view, strict=True):
            instrs = []
            for instr in block.instrs:
                if instr.op == "CALL" and any(
                    record.block is original and record.instruction is instr for record in iter(selectors)
                ):
                    if propose_selectors:
                        matches = tuple(record for record in iter(selectors)
                                        if record.block is original and record.instruction is instr)
                        if (len(matches) == 1 and self.terms.consume(1)
                                and _selector_call_root_bound_8616(matches[0], self.invocation_scope)):
                            instrs.extend(self._segment_surrogates_8616(instr, frozenset({"cs"})))
                        else:
                            instrs.append(instr)
                    else:
                        instrs.extend(self._call_substitutes_8616(original, instr, admitted))
                else:
                    instrs.append(instr)
            result.append(replace(block, instrs=tuple(instrs)))
        return tuple(result)

    @cython.ccall
    def _native_relift_8616(
        self, block: IRBlock, decoded: DecodedRelativeEdge,
    ) -> _NativeRelift8616:
        """Re-lift the bounded transfer-block span under the source authority.

        The re-lift is bounded to ``block.addr .. decoded.next_head`` — the
        imported block extent the decoded terminal must end — and the lifted
        surface must expose coherent address, size, byte, and VEX surfaces
        before any byte comparison runs. Failure at this boundary is typed
        ``NATIVE_SOURCE_UNPROVED`` or ``TRANSFER_FACT_MISMATCH``, never a
        guessed surface.
        """
        project = self.project
        if not _native_source_available_8616(project):
            return _NativeRelift8616(
                None,
                (
                    EntryJumpDomainRefusal8616.NATIVE_SOURCE_UNPROVED,
                    "no x86-16 loader-linear native source authority supplied",
                ),
            )
        size = decoded.next_head - block.addr
        if not 0 < size <= _MAX_NATIVE_RELIFT_BYTES_8616:
            return _NativeRelift8616(
                None,
                (
                    EntryJumpDomainRefusal8616.TRANSFER_FACT_MISMATCH,
                    f"decoded extent 0x{size:x} does not bound the transfer "
                    f"block at 0x{block.addr:x}",
                ),
            )
        try:
            lifted = cast(
                _NativeReliftProject8616, project,
            ).factory.block(
                block.addr, size=size, opt_level=0, collect_data_refs=True,
            )
        except (SimEngineError, SimTranslationError, PyVEXError) as ex:
            # Only named native decode failures mean missing evidence.
            # Programming defects must escape this boundary with their cause.
            return _NativeRelift8616(
                None,
                (
                    EntryJumpDomainRefusal8616.NATIVE_SOURCE_UNPROVED,
                    f"native re-lift of 0x{block.addr:x} failed: {ex}",
                ),
            )
        try:
            lifted_addr = _external_int_8616(
                cast(_NativeReliftBlock8616, lifted).addr,
            )
            lifted_size = _external_int_8616(
                cast(_NativeReliftBlock8616, lifted).size,
            )
            native_len = len(bytes(
                cast(Any, cast(_NativeReliftBlock8616, lifted).bytes),
            ))
        except (AttributeError, TypeError, ValueError):
            return _NativeRelift8616(
                None,
                (
                    EntryJumpDomainRefusal8616.NATIVE_SOURCE_UNPROVED,
                    "re-lifted block lacks byte or VEX surfaces",
                ),
            )
        if operator.ne(lifted_addr, block.addr) or lifted_size != native_len:
            return _NativeRelift8616(
                None,
                (
                    EntryJumpDomainRefusal8616.NATIVE_SOURCE_UNPROVED,
                    "re-lifted block extent is incoherent with the transfer "
                    "block address",
                ),
            )
        return _NativeRelift8616(lifted, None)

    @cython.ccall
    def _native_transfer_binding_8616(
        self,
        block: IRBlock,
        origin: IRInstructionOrigin8616,
        decoded: DecodedRelativeEdge,
    ) -> object:
        """Bind the decoded carrier to the re-lifted native block tail.

        The decoded edge is only a claim: this stage re-lifts the exact
        native block span ``block.addr .. decoded.next_head`` through the
        supplied project source authority and requires the re-lifted tail
        bytes to equal the supplied encoding exactly, the jumpkind to be
        ``Ijk_Boring``, the statement count to equal the imported terminal
        position, and the re-lifted ``next`` expression to read the same
        recorded temporary. No caller-provided tag or copied provenance
        record can substitute for any of these facts; a missing source
        authority is ``NATIVE_SOURCE_UNPROVED``, never assumed.
        """
        if not self.terms.consume(1):
            return (
                EntryJumpDomainRefusal8616.BUDGET_EXCEEDED,
                "native transfer binding budget exhausted",
            )
        relifted = self._native_relift_8616(block, decoded)
        if relifted.failure is not None:
            return relifted.failure
        lifted = cast(_NativeReliftBlock8616, relifted.lifted)
        native_bytes = bytes(cast(Any, lifted.bytes))
        offset = decoded.head - block.addr
        if (
            offset < 0
            or operator.ne(offset + decoded.encoded_size, len(native_bytes))
            or operator.ne(native_bytes[offset:], decoded.encoding)
        ):
            return (
                EntryJumpDomainRefusal8616.TRANSFER_FACT_MISMATCH,
                f"decoded bytes {decoded.encoding.hex()} do not equal the "
                f"native terminal encoding at 0x{decoded.head:x}",
            )
        native_vex = lifted.vex
        if (
            not isinstance(native_vex, pyvex.IRSB)
            or native_vex.jumpkind != "Ijk_Boring"
        ):
            return (
                EntryJumpDomainRefusal8616.TRANSFER_FACT_MISMATCH,
                "re-lifted block is not a boring near-transfer terminal",
            )
        if operator.ne(len(native_vex.statements), origin.statement_index):
            return (
                EntryJumpDomainRefusal8616.TRANSFER_FACT_MISMATCH,
                f"re-lifted statement count {len(native_vex.statements)} "
                f"does not match the imported terminal position "
                f"{origin.statement_index}",
            )
        native_next = native_vex.next
        if (
            not isinstance(native_next, pyvex.expr.RdTmp)
            or operator.ne(native_next.tmp, origin.block_next_tmp)
        ):
            return (
                EntryJumpDomainRefusal8616.TRANSFER_FACT_MISMATCH,
                "re-lifted block-next expression does not read the "
                "recorded temporary",
            )
        return None

    @cython.ccall
    def evaluate(
        self,
        candidate: PendingTerminalJump8616,
        block: IRBlock,
        solution: SegmentStateSolution8616,
        entry_cs: SegmentRegisterState,
        reachable: object,
        blocks_by_addr: Mapping[cython.longlong, IRBlock],
    ) -> cython.bint:
        """Settle one reachable candidate: admit, refuse, or defer.

        Returns True when the candidate is settled this iteration; an
        unreachable transfer block defers for a later fixpoint round.
        """
        native_failure: object
        origin: object
        target: object
        decoded = candidate.decoded
        block_addr = candidate.block_addr
        if block_addr not in reachable:
            return False
        terminal = block.instrs[-1]
        origin = _block_next_origin_8616(terminal, block_addr)
        if origin is None or _transfer_unbound_8616(terminal, decoded, origin):
            self.refuse(
                candidate,
                EntryJumpDomainRefusal8616.TRANSFER_FACT_MISMATCH,
                "decoded transfer does not bind to the imported "
                "block-next terminal JMP",
                block_addr,
            )
            return True
        native_failure = self._native_transfer_binding_8616(
            block, origin, decoded,
        )
        if native_failure is not None:
            reason, detail = native_failure
            self.refuse(candidate, reason, detail, block_addr)
            return True
        self.ledger.record(
            EntryJumpDomainStage8616.TRANSFER,
            "native_bound",
            f"jmp 0x{decoded.head:x} encoding equals the re-lifted "
            "native terminal bytes and block-next expression",
        )
        if not self.cs_invariant(solution, blocks_by_addr, reachable, entry_cs):
            self.refuse(
                candidate,
                EntryJumpDomainRefusal8616.CS_IDENTITY_MISMATCH,
                "cs identity changes on a path inside the entry domain",
                block_addr,
            )
            return True
        self.ledger.record(
            EntryJumpDomainStage8616.SEGMENT,
            "cs_invariant",
            f"cs identity at 0x{decoded.head:x} equals entry live-in",
        )
        target = _window_invariant_target_8616(
            decoded, self.artifact.function_addr,
        )
        if target is None and self.near_call_scope is not None:
            # A scoped proof holds the transfer across the scope's selector
            # domain, not across every selector that fetches it.
            target = _scoped_window_invariant_target_8616(
                decoded, self.artifact.function_addr, self.near_call_scope,
            )
        if target is None:
            premise_target = self._premise_window_target_8616(
                block_addr, decoded,
            )
            if premise_target is None:
                self.refuse(
                    candidate,
                    EntryJumpDomainRefusal8616.JOINT_WINDOW_UNPROVED,
                    self._joint_window_detail_8616(),
                    block_addr,
                )
                return True
            target, premise = premise_target
            self.admitted_invocations[decoded.head] = premise
            self.admitted[decoded.head] = target
            self.block_targets[block_addr] = target
            self.ledger.record(
                EntryJumpDomainStage8616.TRANSFER,
                "admitted",
                f"jmp 0x{decoded.head:x} targets 0x{target:x} under a "
                "source-bound invocation premise",
            )
            return True
        self.admitted[decoded.head] = target
        self.block_targets[block_addr] = target
        self.ledger.record(
            EntryJumpDomainStage8616.TRANSFER,
            "admitted",
            self._admission_detail_8616(decoded.head, target),
        )
        return True

    @cython.ccall
    def _joint_window_detail_8616(self) -> str:
        """Name the selector premise a transfer's decoded target failed."""
        if self.near_call_scope is None:
            return (
                "decoded target is not invariant across the joint "
                "root/transfer selector window"
            )
        return (
            "decoded target does not hold across the near-call scope's "
            "selector domain"
        )

    @cython.ccall
    def _admission_detail_8616(
        self, head: cython.longlong, target: cython.longlong,
    ) -> str:
        """Name the selector premise a fetch-window admission rests on."""
        if self.near_call_scope is None:
            return (
                f"jmp 0x{head:x} targets 0x{target:x} under the entry fetch "
                "domain"
            )
        return (
            f"jmp 0x{head:x} targets 0x{target:x} across the near-call "
            "scope's selector domain"
        )

    def _premise_window_target_8616(
        self, block_addr: cython.longlong, decoded: DecodedRelativeEdge,
    ) -> object:
        """Discharge one transfer through a bound invocation premise.

        Consulted only when the joint fetch-window bound cannot keep the
        decoded target invariant. The resolver must return a complete
        source-bound premise for this exact artifact surface; the premise
        is consumed through the typed discharge check bound to this exact
        block and jump head, and the retained premise is kept on the
        admission for application-time replay.
        """
        block: object
        premise: object
        resolver: object
        resolver = self.invocation_resolver
        if resolver is None or self.project is None:
            return None
        premise = resolver(decoded.head)
        if premise is None:
            return None
        block = next(
            (
                candidate
                for candidate in iter(self.artifact.blocks)
                if operator.eq(candidate.addr, block_addr)
            ),
            None,
        )
        if block is None:
            return None
        from .real16_invocation_domain import (
            real16_invocation_discharges_8616,
            same_real16_entry_scope_8616,
        )

        if self.invocation_scope is not None and not same_real16_entry_scope_8616(
            premise, self.invocation_scope,
        ):
            return None
        target = decoded.next_head + decoded.displacement
        if not real16_invocation_discharges_8616(
            premise,
            project=self.project,
            block=block,
            callsite_addr=decoded.head,
            target_addr=target,
        ):
            return None
        if self.invocation_scope is None:
            self.invocation_scope = premise
        return target, premise

    @cython.ccall
    def fixpoint(self) -> None:
        """Iterate stages 3-5 until no candidate remains or progress stops."""
        entry_cs: object
        failure: object
        region: object
        solution: object
        block_addr: object
        open_candidates = dict(self.pending)
        while open_candidates and self.iterations < self.budget.max_iterations:
            self.iterations += 1
            current_blocks = _patched_blocks_8616(
                self.artifact.blocks, self.block_targets,
            )
            current_blocks = self._call_preservation_view_8616(current_blocks, propose_selectors=True)
            current_by_addr = {block.addr: block for block in iter(current_blocks)}
            region = _reachable_blocks_8616(
                current_by_addr, self.artifact.function_addr,
            )
            transfer_blocks = frozenset(open_candidates) | frozenset(
                self.block_targets,
            )
            failure = self.path_interference(
                current_by_addr, region, transfer_blocks,
            )
            if failure is not None:
                reason, detail = failure
                self.ledger.record(
                    EntryJumpDomainStage8616.PATH, "refused", detail,
                )
                self.refuse_all(open_candidates, reason, detail)
                open_candidates.clear()
                return
            reachable = (
                region.reachable if region is not None else frozenset()
            )
            if self.iterations == 1:
                self.ledger.record(
                    EntryJumpDomainStage8616.PATH,
                    "classified",
                    f"{len(reachable)} reachable blocks carry closed control",
                )
            solution, entry_cs = self.entry_cs_state(current_blocks)
            if solution is None:
                self.refuse_all(
                    open_candidates,
                    EntryJumpDomainRefusal8616.BUDGET_EXCEEDED,
                    "deterministic segment-solve budget exhausted",
                )
                open_candidates.clear()
                return
            if (
                entry_cs is None
                or entry_cs.origin is not SegmentOrigin.PROVEN
            ):
                self.refuse_all(
                    open_candidates,
                    EntryJumpDomainRefusal8616.ENTRY_FETCH_UNPROVED,
                    "entry cs identity is not a proven fetch domain",
                )
                open_candidates.clear()
                return
            progressed = False
            for block_addr in sorted(open_candidates):
                candidate = open_candidates[block_addr]
                if not self.terms.consume(1):
                    self.exhausted = True
                    break
                if self.evaluate(
                    candidate,
                    current_by_addr[block_addr],
                    solution,
                    entry_cs,
                    reachable,
                    current_by_addr,
                ):
                    del open_candidates[block_addr]
                    progressed = True
            if self.exhausted or not progressed:
                break
        leftover_reason = (
            EntryJumpDomainRefusal8616.BUDGET_EXCEEDED
            if self.exhausted or self.iterations >= self.budget.max_iterations
            else EntryJumpDomainRefusal8616.PATH_INCOMPLETE
        )
        detail = (
            "deterministic fixpoint budget exhausted before discharge"
            if leftover_reason is EntryJumpDomainRefusal8616.BUDGET_EXCEEDED
            else "transfer block never became reachable from the entry domain"
        )
        self.refuse_all(open_candidates, leftover_reason, detail)
        open_candidates.clear()

    def reverify(self) -> None:
        """Re-verify admissions under the final published edge set.

        The published graph is revalidated end to end — typed path closure
        (block refusals, exterior successor edges, scalar-effect closure)
        and the rerun segment solver's ``cs`` identity — under the same
        deterministic term budget as the fixpoint. Any break revokes every
        admission with a typed refusal; nothing is silently kept because an
        earlier CS-state join happened to pass.

        On a staged synchronous prove/apply chain the final conditional
        near-call scope authentication and source-digest comparison are
        deferred to the private synchronous application seal, which reruns
        both against fresh state after application callbacks and before
        publishing the result. Standalone proof and application retain
        their own authentication.
        """
        block_addr: object
        entry_cs: object
        failure: object
        region: object
        solution: object
        head: object
        if not self.admitted:
            return
        final_blocks = _patched_blocks_8616(
            self.artifact.blocks, self.block_targets,
        )
        final_blocks = self._call_preservation_view_8616(final_blocks)
        final_by_addr = {block.addr: block for block in iter(final_blocks)}
        region = _reachable_blocks_8616(
            final_by_addr, self.artifact.function_addr,
        )
        failure = self.path_interference(
            final_by_addr, region, frozenset(self.block_targets),
        )
        if failure is None:
            solution, entry_cs = self.entry_cs_state(final_blocks)
            if solution is None:
                failure = (
                    EntryJumpDomainRefusal8616.BUDGET_EXCEEDED,
                    "final-graph segment revalidation exceeded the "
                    "deterministic term budget",
                )
            elif (
                region is None
                or entry_cs is None
                or entry_cs.origin is not SegmentOrigin.PROVEN
                or not self.cs_invariant(
                    solution, final_by_addr, region.reachable, entry_cs,
                )
            ):
                failure = (
                    EntryJumpDomainRefusal8616.CS_IDENTITY_MISMATCH,
                    "published edge set no longer preserves entry "
                    "cs identity",
                )
        if failure is None and self._near_call_final_seal_refused_8616():
            failure = (EntryJumpDomainRefusal8616.CALL_ON_PATH,
                       "conditional near-call dependencies changed during proof")
        if failure is None:
            return
        reason, detail = failure
        self.ledger.record(
            EntryJumpDomainStage8616.PATH, "refused", detail,
        )
        for head in sorted(self.admitted):
            block_addr = next(
                addr for addr, cand in builtins.iter(self.pending.items())
                if operator.eq(cand.decoded.head, head)
            )
            self.refuse(self.pending[block_addr], reason, detail, block_addr)
        self.admitted.clear()
        self.block_targets.clear()

    @cython.ccall
    def _near_call_final_seal_refused_8616(self) -> cython.bint:
        """Final scope authentication the staged seal defers or re-runs.

        A staged synchronous run returns ``False`` here — its private
        operation re-runs the identical authentication and digest inside
        the application core's ``FINAL`` seal after every application
        callback and solver; every other run keeps this final check.
        """
        if self._defer_near_call_final_seal or self.near_call_scope is None:
            return False
        return (
            self.project is None
            or not authenticate_near_call_jump_scope_8616(
                self.near_call_scope,
                project=self.project,
                artifact=self.artifact,
            )
            or operator.ne(self.binding.digest, _source_digest_8616(
                self.artifact.function_addr, self.artifact.blocks,
            ))
        )

    def product(self) -> EntryJumpDomainProof8616:
        """Close the run into the frozen proof product.

        Every admission retains the full conditional-dependency set the
        final revalidated view consumed: the published edge set was
        verified under that surrogate view end to end, so each admitted
        jump is conditional on all of it — an unrelated-looking call on
        the shared reachable region still shaped the same cs invariant.
        """
        dependencies = tuple(
            self.call_dependencies[callsite]
            for callsite in builtins.iter(sorted(self.call_dependencies))
        )
        return EntryJumpDomainProof8616(
            function_addr=self.artifact.function_addr,
            source_binding=self.binding,
            admitted=tuple(
                AdmittedTerminalJump8616(
                    block_addr=next(
                        addr for addr, cand in builtins.iter(self.pending.items())
                        if operator.eq(cand.decoded.head, head)
                    ),
                    head=head,
                    target=target,
                    invocation=self.admitted_invocations.get(head),
                    call_dependencies=dependencies,
                    invocation_scope=self.invocation_scope,
                    near_call_scope=self.near_call_scope,
                )
                for head, target in builtins.iter(sorted(tuple(self.admitted.items())))
            ),
            refusals=tuple(self.refusals),
            ledger=tuple(self.ledger.entries),
            stats=EntryJumpDomainStats8616(
                raw_fact_count=self.raw_count,
                normalized_fact_count=self.normalized,
                classified_fact_count=self.normalized,
                materialized_count=len(self.admitted),
                failure_count=len(self.refusals),
            ),
            terms_consumed=self.terms.consumed,
            iterations=self.iterations,
            call_preservations=self.call_preservations,
            invocation_scope=self.invocation_scope,
            near_call_scope=self.near_call_scope,
        )


@cython.ccall
def _scope_refusal_8616(
    near_call_scope: NearCallJumpScope8616 | None, project: object,
    artifact: IRFunctionArtifact, mixed: cython.bint,
) -> object:
    """Return why no pending transfer may be evaluated under a near-call scope.

    ``(reason, detail)`` for a scope mixed with invocation material or
    failing its full census authentication, or — the scope's own first
    cause, read from its retained steps without re-proving them — for one
    whose entry interval, body window and CALL domains share no selector,
    so the scoped proof has no premise to hold a transfer for. ``None``
    when the scope is usable or absent.
    """
    if near_call_scope is None:
        return None
    if mixed or project is None:
        return (
            EntryJumpDomainRefusal8616.CALL_ON_PATH,
            "conditional near-call scope failed full census authentication",
        )
    if near_call_scope_selector_domain_8616(near_call_scope) is None:
        return (
            EntryJumpDomainRefusal8616.SCOPE_DOMAIN_EMPTY,
            "the near-call scope's entry interval, body window and CALL "
            "domains share no selector",
        )
    if authenticate_near_call_jump_scope_8616(
        near_call_scope, project=project, artifact=artifact,
    ):
        return None
    return (
        EntryJumpDomainRefusal8616.CALL_ON_PATH,
        "conditional near-call scope failed full census authentication",
    )


@cython.ccall
def prove_entry_jump_domains_8616(
    artifact: IRFunctionArtifact,
    evidence_by_block: Mapping[cython.longlong, TerminalJumpEvidence8616],
    *,
    project: object | None = None,
    budget: EntryJumpDomainBudget8616 | None = None,
    call_preservations: object = (),
    invocation_resolver: Callable[
        [int], Real16InvocationDomain8616 | None
    ] | None = None,
    near_call_scope: NearCallJumpScope8616 | None = None,
    offered_invocation_scope: Real16InvocationDomain8616 | None = None,
) -> EntryJumpDomainProof8616:
    """Prove pending terminal jumps against the function-entry fetch domain.

    ``offered_invocation_scope`` retains the explicit consuming root for
    conditional CALL records, including original scoped callee records. Selector
    evidence authorizes only CS preservation; full callee effects still require
    their own complete dependency checks against that root. Neither becomes
    universal evidence through an offered scope.
    Unoffered callers retain their existing resolver-based proof route.

    The standalone public prove keeps its own complete final
    re-verification — including the conditional near-call scope
    authentication and source-digest comparison — before any product
    returns; only the owner's private staged synchronous prove/apply
    operation defers that seal into the application core.

    ``project`` is the required native source authority: each decoded
    carrier is bound to the real mapped bytes and re-lifted ``next``
    expression of its transfer block before it may discharge. Callers
    without that authority get an honest ``NATIVE_SOURCE_UNPROVED`` refusal
    for every candidate — a standalone artifact alone cannot prove that a
    supplied encoding is the native one.

    Each candidate must survive five stages: the native root fetch head is a
    decoded entry block; the block/instruction census is complete; typed
    control edges reach the transfer with no unproved call, CS write, or
    opaque terminal on any path; the rerun segment solver proves CS identity
    unchanged from the entry state at every reachable instruction; and the
    decoded transfer facts bind to the imported JMP — its recorded
    block-``next`` origin, its symbolic operand identity, and the re-lifted
    native bytes — with a joint-window-invariant target. Candidates failing
    any stage keep their default refusal.

    ``call_preservations`` carries exact per-callsite CS-preservation
    evidence bound to this identical artifact's block and instruction
    objects. Only a still-complete proof replaces its call with the proved
    segment-boundary writes for the gate and solver views; every other call
    keeps the default CALL_ON_PATH refusal. The retained chain — in-flight
    caller object identity, decoded native callsite entry, operand target
    binding, and the callee's registered artifact coverage plus segment
    effect closure — is revalidated at every consumption and again under
    final re-verification, each consult charged one deterministic term.

    ``near_call_scope`` authenticates a complete conditional CALL census
    under one native incoming near-call entry. CS identity is proved at every
    reachable instruction using the existing segment solver; conditional call
    effects are inductive steps. The root selector interval remains an explicit
    premise on the proof and each admission. Mixing invocation and near-call
    scopes refuses.

    ``invocation_resolver`` maps one pending jump head to a complete
    source-bound caller-domain premise (``Real16InvocationDomain8616``)
    or ``None``; it is consulted only when the joint fetch-window bound
    cannot keep the decoded target invariant. A premise that discharges is
    retained on the admission record and replayed end to end by
    ``apply_entry_jump_domain_8616``.
    """
    return _prove_entry_jump_domains_8616(
        artifact,
        evidence_by_block,
        project=project,
        budget=budget,
        call_preservations=call_preservations,
        invocation_resolver=invocation_resolver,
        near_call_scope=near_call_scope,
        offered_invocation_scope=offered_invocation_scope,
        defer_near_call_final_seal=False,
    )


def _prove_entry_jump_domains_8616(
    artifact: IRFunctionArtifact,
    evidence_by_block: Mapping[cython.longlong, TerminalJumpEvidence8616],
    *,
    project: object | None = None,
    budget: EntryJumpDomainBudget8616 | None = None,
    call_preservations: object = (),
    invocation_resolver: Callable[
        [int], Real16InvocationDomain8616 | None
    ] | None = None,
    near_call_scope: NearCallJumpScope8616 | None = None,
    defer_near_call_final_seal: cython.bint = False,
    offered_invocation_scope: Real16InvocationDomain8616 | None = None,
) -> EntryJumpDomainProof8616:
    """Run the shared proof core for the public and staged routes.

    ``defer_near_call_final_seal`` is private to the prove/apply owner:
    it suppresses only the run's final conditional near-call scope
    authentication and source-digest comparison, and only because the
    owner's staged synchronous operation re-runs both inside the
    application core's final seal after every application callback and
    solver. The returned proof is an intermediate of that private
    operation and is never published on its own.
    """
    scope_refusal: object
    reason: EntryJumpDomainRefusal8616
    detail: object
    pending = collect_pending_terminal_jumps_8616(evidence_by_block)
    binding = EntryJumpDomainSourceBinding8616(
        function_addr=artifact.function_addr,
        block_count=len(artifact.blocks),
        digest=_source_digest_8616(artifact.function_addr, artifact.blocks),
        pending=tuple(pending[addr] for addr in builtins.iter(sorted(pending))),
    )
    run = _ProofRun8616(
        artifact,
        pending,
        raw_count=len(evidence_by_block),
        normalized=len(pending),
        project=project,
        binding=binding,
        budget=budget or EntryJumpDomainBudget8616(),
        call_preservations=call_preservations,
        invocation_resolver=invocation_resolver,
        near_call_scope=near_call_scope,
        offered_invocation_scope=offered_invocation_scope,
        defer_near_call_final_seal=defer_near_call_final_seal,
    )
    scope_refusal = None if not pending else _scope_refusal_8616(
        near_call_scope, project, artifact,
        bool(call_preservations or invocation_resolver is not None
             or offered_invocation_scope is not None),
    )
    if scope_refusal is not None:
        reason, detail = scope_refusal
        run.refuse_all(pending, reason, detail)
    elif pending and not _native_source_available_8616(project):
        run.refuse_all(
            pending,
            EntryJumpDomainRefusal8616.NATIVE_SOURCE_UNPROVED,
            "no loader-linear x86-16 native source authority was supplied; "
            "a decoded carrier alone cannot prove native bytes",
        )
    elif pending and run.stage_entry() and run.stage_census():
        run.fixpoint()
        run.reverify()
    run.ledger.record(
        EntryJumpDomainStage8616.TRANSFER,
        "closed",
        f"{len(run.admitted)} jumps discharged, "
        f"{len(run.refusals)} refusals retained",
    )
    return run.product()


@cython.ccall
def _application_admission_failure_8616(
    proof: EntryJumpDomainProof8616,
    root: cython.longlong,
    artifact_blocks: object,
    invocation_scope: Real16InvocationDomain8616 | None = None,
) -> object:
    """Check every published edge against its unique decoded pending transfer.

    Source membership alone cannot bind a target: a changed admission may
    retain the original block and instruction head. Reuse the same entry
    window theorem that issued the target, and reject duplicate block
    admissions before the patch loop could silently overwrite an edge. An
    admission discharged by a retained invocation premise is instead
    revalidated through the premise's own end-to-end replay, bound to the
    consuming artifact's identical block object and the recorded jump head
    and target.
    """
    candidate: object
    dependency_failure: object
    jump: object
    recorded: object
    account: object = _debug_account_new_8616()
    step_started: cython.double
    pending: dict[tuple[cython.longlong, cython.longlong], PendingTerminalJump8616] = {}
    for recorded in proof.source_binding.pending:
        key = (recorded.block_addr, recorded.decoded.head)
        if key in pending:
            return "recorded pending candidate is ambiguous"
        pending[key] = recorded
    blocks_by_addr = {block.addr: block for block in iter(artifact_blocks)}
    seen_blocks: set[cython.longlong] = set()
    for jump in proof.admitted:
        candidate = pending.get((jump.block_addr, jump.head))
        if candidate is None:
            return (
                f"admitted jump at 0x{jump.head:x} is not backed by a "
                "recorded pending candidate"
            )
        if jump.block_addr in seen_blocks:
            return "multiple admitted jumps claim the same terminal block"
        seen_blocks.add(jump.block_addr)
        step_started = _debug_step_started_8616()
        dependency_failure = _call_dependency_failure_8616(
            jump, proof, artifact_blocks, invocation_scope,
        )
        _debug_account_8616(account, "dependency", step_started)
        if dependency_failure is not None:
            return dependency_failure
        step_started = _debug_step_started_8616()
        target = _window_invariant_target_8616(candidate.decoded, root)
        if target is None and proof.near_call_scope is not None:
            # The same selector premise that issued the admission.
            target = _scoped_window_invariant_target_8616(
                candidate.decoded, root, proof.near_call_scope,
            )
        _debug_account_8616(account, "window", step_started)
        if (
            not _word_jump_form_8616(candidate.decoded)
            or type(jump.target) is not int
        ):
            return "admitted target does not match its decoded entry-window transfer"
        step_started = _debug_step_started_8616()
        redischarges = not operator.ne(target, jump.target) or _premise_redischarges_8616(
            jump, blocks_by_addr.get(jump.block_addr),
        )
        _debug_account_8616(account, "premise", step_started)
        if not redischarges:
            return (
                "admitted target does not match its decoded "
                "entry-window transfer"
            )
    step_started = _debug_step_started_8616()
    final_failure = _application_final_calls_failure_8616(proof, artifact_blocks, account)
    _debug_account_8616(account, "final_calls", step_started)
    _debug_account_report_8616("admission", account)
    return final_failure


@cython.ccall
def _debug_account_new_8616() -> object:
    """Return a fresh debug accumulator, or ``None`` without ``INERTIA_DEBUG_TIMING``."""
    if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
        return {}
    return None


@cython.ccall
def _debug_account_8616(account: object, step: object, started: cython.double) -> None:
    """Add one step's elapsed time to a debug accumulator."""
    if account is not None and started > 0.0:
        import time

        account[step] = account.get(step, 0.0) + (time.perf_counter() - started)


@cython.ccall
def _debug_account_report_8616(label: object, account: object) -> None:
    """Print one accumulator as a ``[app-dbg]`` line."""
    if account is not None:
        import sys

        parts: list[str] = []
        for step in sorted(account):
            parts.append(f"{step}={account[step]:.3f}s")
        print(f"[app-dbg] {label}_split {' '.join(parts)}", file=sys.stderr, flush=True)


def _application_dependency_facts_8616(proof: EntryJumpDomainProof8616) -> object:
    """Pin original edge/dependency fields across the final shared CALL callback."""
    from .declared_selector_scoped_callee import _scope_facts

    seen: set[cython.longlong] = set()
    return (
        id(proof.invocation_scope), _scope_facts(proof.invocation_scope, seen),
        tuple((id(jump), jump.block_addr, jump.head, jump.target,
               id(jump.invocation), _scope_facts(jump.invocation, seen),
               id(jump.invocation_scope), _scope_facts(jump.invocation_scope, seen),
               id(jump.near_call_scope),
               tuple((id(item), item.callsite_addr, id(item.record), id(item.scope),
                      _scope_facts(item.scope, seen)) for item in iter(jump.call_dependencies)))
              for jump in iter(proof.admitted)),
    )


@cython.ccall
def _application_final_calls_failure_8616(
    proof: EntryJumpDomainProof8616, artifact_blocks: object, account: object = None,
) -> object:
    """Run one fresh shared record consume after all edge/scope callbacks."""
    failure: object
    jump: object
    step_started: cython.double
    if proof.admitted and proof.near_call_scope is None:
        step_started = _debug_step_started_8616()
        before = _application_dependency_facts_8616(proof)
        _debug_account_8616(account, "facts", step_started)
        step_started = _debug_step_started_8616()
        expected = _source_call_dependencies_8616(proof, artifact_blocks, proof.invocation_scope)
        _debug_account_8616(account, "source_deps", step_started)
        step_started = _debug_step_started_8616()
        facts_stable = operator.ne(_application_dependency_facts_8616(proof), before)
        _debug_account_8616(account, "facts", step_started)
        if facts_stable:
            return "retained edge or invocation dependencies changed during CALL consumption"
        for jump in proof.admitted:
            failure = _call_dependency_records_failure_8616(jump, expected)
            if failure is not None:
                return failure
    if (not proof.stats.closed or operator.ne(len(proof.admitted), proof.stats.materialized_count)
            or operator.ne(len(proof.refusals), proof.stats.failure_count)):
        return "proof accounting does not close over its admissions and refusals"
    return None


def _selector_call_root_bound_8616(
    record: EntryDomainCallPreservation8616,
    scope: object,
) -> cython.bint:
    """Bind selector authority to the exact offered declared root and CALL."""
    projection: object
    selector: object
    source: object
    from .real16_invocation_domain import DeclaredFunctionEntryLink8616, Real16InvocationDomain8616

    selector = record.selector_scope
    projection = record.selector_projection
    if scope is None or type(scope) is not Real16InvocationDomain8616 or selector is None or projection is None:
        return False
    root = selector.root_link
    source = selector.source
    if type(root) is not DeclaredFunctionEntryLink8616 or source is None:
        return False
    return (
        scope.chain is root and scope.project is selector.project
        and scope.boot is source.boot and scope.boot_recompute is source.boot_recompute
        and scope.declared_services is source.declared_services
        and root.admission is selector.admission
        and record.artifact is root.artifact and record.boundary is root.boundary
        and root.boundary.project is scope.project and record.required_scope is None
        and operator.eq(projection.incoming_cs, scope.entry_segment)
        and any(offered is record for offered in iter(scope.entry_call_preservations))
        and projection.block is record.block and projection.instruction is record.instruction
        and any(block is record.block for block in iter(root.artifact.blocks))
        and any(row is record.instruction for row in iter(record.block.instrs))
    )


@cython.ccall
def _selector_call_preserves_cs_8616(
    record: EntryDomainCallPreservation8616,
    scope: Real16InvocationDomain8616 | None,
) -> cython.bint:
    """Consume only CS preservation, with exact root binding after callbacks."""
    selector: object
    from .real16_invocation_domain import same_real16_entry_scope_8616

    if not _selector_call_root_bound_8616(record, scope):
        return False
    selector = record.selector_scope
    assert selector is not None
    if not same_real16_entry_scope_8616(scope, scope):
        return False
    if not record.complete_for_selector(selector):
        return False
    return (same_real16_entry_scope_8616(scope, scope)
            and _selector_call_root_bound_8616(record, scope))


def _selector_call_batch_8616(
    records: object,
    scope: Real16InvocationDomain8616 | None,
) -> tuple[EntryDomainCallPreservation8616, ...]:
    """Consume exact selector records once and expose originals only synchronously."""
    selector: object
    from .entry_domain_call_preservation import consume_entry_selector_call_preservation_batch_8616
    from .real16_invocation_domain import same_real16_entry_scope_8616

    if not records:
        return ()
    selector = records[0].selector_scope
    if selector is None or not all(
        record.selector_scope is selector and _selector_call_root_bound_8616(record, scope)
        for record in iter(records)
    ) or not same_real16_entry_scope_8616(scope, scope):
        return ()
    from .declared_selector_scoped_callee import _scope_facts

    before = _scope_facts(scope, set())
    verdicts = consume_entry_selector_call_preservation_batch_8616(records, selector)
    if (operator.ne(len(verdicts), len(records)) or not same_real16_entry_scope_8616(scope, scope)
            or operator.ne(_scope_facts(scope, set()), before)
            or not all(_selector_call_root_bound_8616(record, scope) for record in iter(records))):
        return ()
    return tuple(record for record, admitted in builtins.iter(zip(records, verdicts, strict=True)) if admitted)


@cython.ccall
def _call_preserved_registers_8616(
    record: EntryDomainCallPreservation8616,
    scope: Real16InvocationDomain8616 | None,
) -> object:
    """Keep selector-only CS evidence distinct from full segment effects."""
    if record.selector_projection is not None:
        return frozenset({"cs"}) if _selector_call_preserves_cs_8616(record, scope) else frozenset()
    # The owned projection freshly authenticates this scope and returns no
    # effects on refusal. A preceding complete_for call would replay it twice.
    return frozenset(record.preserved_registers_for(scope))


def _source_call_dependencies_8616(
    proof: EntryJumpDomainProof8616,
    blocks: object,
    scope: Real16InvocationDomain8616 | None,
) -> object:
    """Reconstruct the complete CALL census from the exact applying source.

    All source calls must close before application. This intentionally refuses
    an unproved off-path call too: retained dependencies cannot authenticate a
    reduced caller surface or omit a source row by deleting its record.
    """
    block: object
    instruction: object
    expected: list[EntryDomainCallPreservation8616] = []
    consumed: set[cython.longlong] = set()
    for block in blocks:
        for instruction in block.instrs:
            if instruction.op != "CALL":
                continue
            records = tuple(
                record for record in iter(proof.call_preservations)
                if record.block is block and record.instruction is instruction
            )
            if len(records) != 1:
                if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
                    import sys as _sys
                    print(f"[census-dbg] refuse records n={len(records)} at {instruction.addr:#x}", file=_sys.stderr, flush=True)
                return None
            record = records[0]
            if operator.ne(record.callsite_addr, instruction.addr) or id(record) in consumed:
                if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
                    import sys as _sys
                    print(f"[census-dbg] refuse addr/dup at {instruction.addr:#x}", file=_sys.stderr, flush=True)
                return None
            consumed.add(id(record))
            if (record.selector_projection is None
                    and "cs" not in _call_preserved_registers_8616(record, scope)):
                if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
                    import sys as _sys
                    print(f"[census-dbg] refuse cs-preserved at {instruction.addr:#x}", file=_sys.stderr, flush=True)
                return None
            if record.required_scope is not None or record.selector_projection is not None:
                expected.append(record)
    if operator.ne(len(consumed), len(proof.call_preservations)):
        if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
            import sys as _sys
            print(f"[census-dbg] refuse total consumed={len(consumed)} preservations={len(proof.call_preservations)}", file=_sys.stderr, flush=True)
        return None
    selectors = tuple(record for record in iter(expected) if record.selector_projection is not None)
    if operator.ne(len(_selector_call_batch_8616(selectors, scope)), len(selectors)):
        if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
            import sys as _sys
            print(f"[census-dbg] refuse selector batch selectors={len(selectors)}", file=_sys.stderr, flush=True)
        return None
    return tuple(sorted(expected, key=lambda record: record.callsite_addr))


@cython.ccall
def _near_scope_admission_failure_8616(
    jump: AdmittedTerminalJump8616, proof: EntryJumpDomainProof8616,
) -> object:
    """Reject foreign near-call projections or mixed invocation premises."""
    if proof.near_call_scope is None or jump.near_call_scope is not proof.near_call_scope:
        return "admission retained a foreign near-call scope"
    if any((jump.invocation is not None, jump.invocation_scope is not None,
            proof.invocation_scope is not None, bool(proof.call_preservations),
            bool(jump.call_dependencies))):
        return "conditional near-call admission has mixed scope"
    return None


@cython.ccall
def _call_dependency_failure_8616(
    jump: AdmittedTerminalJump8616,
    proof: EntryJumpDomainProof8616,
    blocks: object,
    invocation_scope: Real16InvocationDomain8616 | None,
) -> object:
    """Replay the source census and require one common explicitly consumed scope."""
    scope: object
    dependency: object
    from .real16_invocation_domain import same_real16_entry_scope_8616

    if proof.near_call_scope is not None or jump.near_call_scope is not None:
        return _near_scope_admission_failure_8616(jump, proof)
    scope = proof.invocation_scope
    if not same_real16_entry_scope_8616(jump.invocation_scope, scope):
        return "admission does not retain the common consuming entry"
    if scope is not None and not same_real16_entry_scope_8616(invocation_scope, scope):
        return "conditional admission requires its explicit consuming entry"
    if (
        jump.invocation is not None
        and not same_real16_entry_scope_8616(jump.invocation, scope)
    ):
        return "jump transfer and conditional calls require different entries"
    for dependency in jump.call_dependencies:
        if type(dependency) is not _ScopedCallDependency8616:
            return "retained call dependency is not a typed scope projection"
        if not same_real16_entry_scope_8616(dependency.scope, scope):
            return "retained dependency does not share the consuming entry"
    return None


@cython.ccall
def _call_dependency_records_failure_8616(
    jump: AdmittedTerminalJump8616,
    expected: object,
) -> object:
    """Match final source admissions to original dependency objects without callbacks."""
    dependency: object
    record: object
    if expected is None or operator.ne(len(expected), len(jump.call_dependencies)):
        return "retained dependencies do not close over the source CALL census"
    for record, dependency in zip(expected, jump.call_dependencies, strict=True):
        if type(dependency) is not _ScopedCallDependency8616:
            return "retained call dependency is not a typed scope projection"
        if dependency.record is not record or operator.ne(dependency.callsite_addr, record.callsite_addr):
            return "retained dependency is duplicated, foreign, or out of census order"
    return None


@cython.ccall
def _premise_redischarges_8616(
    jump: AdmittedTerminalJump8616, block: object,
) -> cython.bint:
    """Replay a retained invocation premise against its admission record.

    The premise retained on the admission must still be complete — its own
    ``complete`` property re-derives the whole evidence chain, including a
    chained parent caller premise — and it must still discharge the
    recorded callsite head and target against the consuming artifact's
    identical block object. A window-discharged admission retains no
    premise, so any target drift there stays refused.
    """
    premise: object
    premise = jump.invocation
    if premise is None or block is None:
        return False
    from .real16_invocation_domain import (
        Real16InvocationDomain8616,
        real16_invocation_discharges_8616,
    )

    if not isinstance(premise, Real16InvocationDomain8616):
        return False
    if not premise.complete:
        return False
    return bool(real16_invocation_discharges_8616(
        premise,
        project=premise.project,
        block=block,
        callsite_addr=jump.head,
        target_addr=jump.target,
    ))


def _scoped_step_interval_8616(
    scope: NearCallJumpScope8616, theorem: object,
) -> object:
    """Return the interval one scoped CALL step is conditional on, or ``None``.

    The step's theorem is the selector-window owner's product: the scope's
    entry interval narrowed to the selectors under which the CALL at the
    theorem's coordinates fetches and reaches its target. Malformed
    coordinates give ``None``.
    """
    from inertia.semantics.conditional_near_call_target import (
        ConditionalNearCallTargetTheorem8616,
        conditional_callsite_interval_8616,
    )
    from inertia.semantics.direct_near_call_target_binding import (
        DirectNearCallCoordinates8616,
    )

    if type(theorem) is not ConditionalNearCallTargetTheorem8616:
        return None
    callsite, next_addr, target = (
        theorem.callsite_addr, theorem.next_addr, theorem.target_addr,
    )
    if not (
        type(callsite) is int
        and type(next_addr) is int
        and type(target) is int
    ):
        return None
    return conditional_callsite_interval_8616(
        scope.context, DirectNearCallCoordinates8616(callsite, next_addr, target),
    )


@cython.ccall
def _scoped_step_proven_inside_8616(
    step: ConditionalNearCallPreservation8616, interval: object,
) -> cython.bint:
    """Return whether the step's callee domain exists and lies inside its interval."""
    domain = step.callee_domain
    if type(domain) is not ConditionalCalleeSelectorDomain8616 or type(interval) is not tuple:
        return False
    low, high = typing.cast(tuple[int, int], interval)
    return bool(domain.selector_low >= low and domain.selector_high <= high)


def _admit_application_calls_8616(
    artifact: IRFunctionArtifact, proof: EntryJumpDomainProof8616,
    blocks: object, scope: NearCallJumpScope8616,
    seal: _ApplicationSealTiming8616,
) -> object:
    """Discharge each exact callsite interval on the final application graph.

    The authenticated conditional callee effects are induction steps; the
    existing bounded solver must retain entry CS at every reachable
    instruction. Every source CALL must be reachable. EAGER reauthenticates
    native evidence after solving. FINAL defers this identical check to the
    application core seal after all callbacks, before any result publishes.
    """
    entry_cs: object
    region: object
    solution: object
    theorem: object
    step: object
    pending = {row.block_addr: row for row in iter(proof.source_binding.pending)}
    run = _ProofRun8616(
        artifact, pending, raw_count=len(pending), normalized=len(pending),
        project=scope.project, binding=proof.source_binding,
        budget=EntryJumpDomainBudget8616(), near_call_scope=scope,
    )
    if not run.stage_entry() or not run.stage_census():
        return ScopedCallTargetStatus8616.UNPROVED
    solver_blocks = run._call_preservation_view_8616(blocks)
    by_addr = {block.addr: block for block in iter(solver_blocks)}
    region = _reachable_blocks_8616(by_addr, artifact.function_addr)
    if region is None or run.path_interference(
        by_addr, region, frozenset(jump.block_addr for jump in iter(proof.admitted)),
    ) is not None:
        return ScopedCallTargetStatus8616.UNPROVED
    solution, entry_cs = run.entry_cs_state(solver_blocks)
    if (solution is None or entry_cs is None or entry_cs.origin is not SegmentOrigin.PROVEN
            or not run.cs_invariant(solution, by_addr, region.reachable, entry_cs)):
        return ScopedCallTargetStatus8616.UNPROVED
    admitted: list[AdmittedScopedCallTarget8616] = []
    for step in scope.preservations:
        theorem = step.theorem
        if theorem is None or theorem.block is None or theorem.instruction is None:
            return ScopedCallTargetStatus8616.UNPROVED
        # Each step is conditional on its own interval: the entry interval
        # narrowed to the selectors under which that CALL reaches its target.
        # It is proven only on its callee domain, which lies inside that interval.
        interval = _scoped_step_interval_8616(scope, theorem)
        target, next_addr = theorem.target_addr, theorem.next_addr
        if (
            theorem.block.addr not in region.reachable
            or type(target) is not int
            or type(next_addr) is not int
            or not _scoped_step_proven_inside_8616(step, interval)
            or operator.ne(_step_selector_interval_8616(theorem), interval)
        ):
            return ScopedCallTargetStatus8616.UNPROVED
        admitted.append(AdmittedScopedCallTarget8616(
            theorem.block, theorem.instruction, scope, target, next_addr,
        ))
    # No selector may satisfy every step: the caller is then proven for none.
    if near_call_scope_selector_domain_8616(scope) is None:
        return ScopedCallTargetStatus8616.UNPROVED
    if seal is _ApplicationSealTiming8616.EAGER and (
            not authenticate_near_call_jump_scope_8616(scope, project=scope.project, artifact=artifact)
            or operator.ne(proof.source_binding.digest, _source_digest_8616(artifact.function_addr, artifact.blocks))):
        return ScopedCallTargetStatus8616.STALE_SOURCE
    return tuple(admitted)


@cython.ccall
def _declared_call_continuations_8616(
    records: object,
) -> object:
    """Prepare native continuations before fresh dependency admission and sealing.

    A retained conditional callee record has no selector projection. Its decoded
    CALL census provides the continuation candidate; only the subsequent full
    dependency checks authorize the target and its consuming entry scope.
    """
    coordinates: object
    projection: object
    record: object
    from inertia.frontend.x86_16.frontend_direct_callsite_index import DecodedDirectCallsite8616

    continuations: list[cython.longlong] = []
    for record in records:
        projection = record.selector_projection
        if projection is not None:
            next_addr = projection.next_addr
        else:
            entry = record.entry
            if type(entry) is not DecodedDirectCallsite8616:
                return None
            coordinates = entry.bound_near_coordinates(record.boundary)
            if coordinates is None:
                return None
            next_addr = coordinates[0]
        if type(next_addr) is not int:
            return None
        continuations.append(next_addr)
    return tuple(continuations)


def _admit_declared_application_calls_8616(
    artifact: IRFunctionArtifact, proof: EntryJumpDomainProof8616,
    scope: Real16InvocationDomain8616,
) -> object:
    """Project native targets after fresh admission of every CALL dependency.

    Selector projections use their canonical batch; original scoped callee
    records retain their full dependency and entry-scope checks. Continuations
    come from bound native CALL bytes. This is target authority only: no callee
    return, register or stack effect is inferred. Every later consumer replays
    the retained dependencies before using these synchronous application results.
    """
    continuations: object
    next_addr: object
    record: object
    records = proof.call_preservations
    if proof.invocation_scope is not scope or proof.near_call_scope is not None:
        return ScopedCallTargetStatus8616.UNPROVED
    calls = tuple((block, instruction) for block in iter(artifact.blocks)
                  for instruction in iter(block.instrs) if instruction.op == "CALL")
    if operator.ne(len(records), len(calls)) or any(
        sum(record.block is block and record.instruction is instruction
            and record.artifact is artifact for record in iter(records)) != 1
        for block, instruction in iter(calls)
    ):
        return ScopedCallTargetStatus8616.UNPROVED
    dependencies = _application_dependency_facts_8616(proof)
    continuations = _declared_call_continuations_8616(records)
    if continuations is None or _source_call_dependencies_8616(proof, artifact.blocks, scope) is None:
        return ScopedCallTargetStatus8616.UNPROVED
    if (operator.ne(_application_dependency_facts_8616(proof), dependencies)
            or proof.invocation_scope is not scope or proof.call_preservations is not records
            or operator.ne(proof.source_binding.digest, _source_digest_8616(artifact.function_addr, artifact.blocks))):
        return ScopedCallTargetStatus8616.STALE_SOURCE
    admitted: list[AdmittedScopedCallTarget8616] = []
    for record, next_addr in zip(records, continuations, strict=True):
        if type(record.target_addr) is not int:
            return ScopedCallTargetStatus8616.UNPROVED
        # Dependency admission authenticated each exact symbolic binding or
        # constant operand. The final seal also binds the prepared continuation.
        admitted.append(AdmittedScopedCallTarget8616(
            record.block, record.instruction, scope, record.target_addr, next_addr))
    return tuple(admitted)


@cython.ccall
def _requested_application_calls_8616(
    artifact: IRFunctionArtifact, proof: EntryJumpDomainProof8616,
    blocks: object, scope: object,
    mode: EntryProjectionMode8616,
    seal: _ApplicationSealTiming8616,
    invocation_scope: object,
) -> object:
    """Run outgoing-call admission only for an explicit semantic consumer."""
    if type(mode) is not EntryProjectionMode8616:
        raise TypeError("projection mode must be an EntryProjectionMode8616")
    if mode is EntryProjectionMode8616.CONTROL_ONLY:
        return ScopedCallTargetStatus8616.NOT_REQUESTED
    if scope is None:
        if invocation_scope is None:
            return ScopedCallTargetStatus8616.UNPROVED
        return _admit_declared_application_calls_8616(artifact, proof, invocation_scope)
    return _admit_application_calls_8616(artifact, proof, blocks, scope, seal)


class _ApplicationSealTiming8616(Enum):
    """When the application core runs the near-call scope seal.

    ``EAGER`` is the standalone public route: the complete scope
    authentication and source-digest comparison run at application
    entry, before any admission callback. ``FINAL`` is the owner's
    private staged synchronous prove/apply operation: the same
    authentication and a fresh digest against the proof's original
    binding run only after every application callback and solver has
    finished, so a source surface moved inside those callbacks still
    refuses instead of publishing.
    """

    EAGER = "eager"
    FINAL = "final"


@dataclasses.dataclass(frozen=True, )
class _SealedEntryJumpDomain8616:
    """A proof admitted inside one sealed synchronous prove/apply stage.

    The pair never leaves the prove/apply owner unsealed: ``application``
    already ran the final scope authentication and original-binding
    digest after every application callback and solver, and a refused
    seal is carried by its typed status — the proof is never published
    on its own as admitted evidence.
    """

    proof: EntryJumpDomainProof8616
    application: EntryJumpDomainApplication8616


@cython.ccall
def apply_entry_jump_domain_8616(
    artifact: IRFunctionArtifact, proof: EntryJumpDomainProof8616,
    *, invocation_scope: Real16InvocationDomain8616 | None = None,
    near_call_scope: NearCallJumpScope8616 | None = None,
    projection_mode: EntryProjectionMode8616 = EntryProjectionMode8616.CONTROL_ONLY,
) -> EntryJumpDomainApplication8616:
    """Materialize admitted targets into successors, operands, and refusals.

    Control-only is the default and does not solve outgoing CALL obligations.
    CALL_TARGETS explicitly requests their fresh bounded admission census.
    Conditional near-call admissions additionally require the identical
    ``near_call_scope`` supplied explicitly, reauthenticated over the complete
    source CALL census. APPLIED retains that premise and is not universal proof.

    Application is bound to the exact input the proof consumed, and the
    consuming artifact supplies its own root: ``artifact.function_addr``
    must equal the proved root recorded in the source binding, so a proof
    cannot discharge onto an artifact whose function root moved after the
    proof ran — the proof's own recorded root is never trusted as the
    current one. The artifact's blocks must then recompute the recorded
    canonical source digest — every instruction field, captured temporary
    identity, block refusal, successor edge, and the block set's
    membership and order — and every admitted edge must be uniquely backed
    by a recorded pending candidate with the same decoded entry-window
    target. Any mismatch returns a typed
    ``STALE_INPUT`` non-result with the input blocks unmodified and an
    ``APPLICATION_INPUT_STALE`` refusal; a proof that cleared no candidate
    returns ``EMPTY`` with the input unchanged. Only on ``APPLIED`` does a
    discharged jump add its proven loader-linear target to the block's
    successor set, rewrite the retained JMP operand to the same proven
    constant the importer would have emitted, and remove only the specific
    ``SELECTOR_WINDOW_UNPROVED`` refusal the proof discharged. No other
    refusal or instruction is touched.
    """
    return _apply_entry_jump_domain_core_8616(
        artifact,
        proof,
        invocation_scope=invocation_scope,
        near_call_scope=near_call_scope,
        projection_mode=projection_mode,
        seal=_ApplicationSealTiming8616.EAGER,
    )


@dataclasses.dataclass(frozen=True, )
class _ApplicationInputPins8616:
    """Original admission identities and scalar binding, retained across callbacks."""

    binding: EntryJumpDomainSourceBinding8616
    digest: object
    root: cython.longlong
    admitted: object
    scope: NearCallJumpScope8616 | None


@cython.ccall
def _final_application_seal_refused_8616(
    artifact: IRFunctionArtifact,
    proof: EntryJumpDomainProof8616,
    pins: _ApplicationInputPins8616,
) -> cython.bint:
    """Reauthenticate after callbacks, then reconcile the original admission pins."""
    scope: object
    scope = pins.scope
    if scope is not None and not authenticate_near_call_jump_scope_8616(
        scope, project=scope.project, artifact=artifact,
    ):
        return True
    identities_match = (
        proof.source_binding is pins.binding
        and proof.near_call_scope is scope
        and proof.admitted is pins.admitted
    )
    roots_match = (
        operator.eq(artifact.function_addr, pins.root)
        and operator.eq(proof.function_addr, pins.root)
        and operator.eq(pins.binding.function_addr, pins.root)
    )
    _result = (
        not identities_match or not roots_match
        or operator.ne(pins.binding.digest, pins.digest)
        or operator.ne(pins.digest, _source_digest_8616(artifact.function_addr, artifact.blocks))
    )
    if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
        import sys as _sys
        print(
            f"[seal-dbg] refused identities={identities_match} roots={roots_match} "
            f"binding_digest_eq={operator.eq(pins.binding.digest, pins.digest)} "
            f"artifact_digest_eq={operator.eq(pins.digest, _source_digest_8616(artifact.function_addr, artifact.blocks))} "
            f"addr={artifact.function_addr:#x} nblocks={len(artifact.blocks)}",
            file=_sys.stderr, flush=True,
        )
    return _result


@cython.ccall
def _stale_sealed_application_8616(
    artifact: IRFunctionArtifact,
    unproved_call_stats: EntryJumpDomainStats8616,
) -> EntryJumpDomainApplication8616:
    """Typed non-result when the post-callback seal refuses the surface."""
    return EntryJumpDomainApplication8616(
        status=EntryJumpDomainApplicationStatus8616.STALE_INPUT,
        call_target_status=ScopedCallTargetStatus8616.STALE_SOURCE,
        call_target_stats=unproved_call_stats,
        blocks=artifact.blocks,
        applied=(),
        refusals=(
            IRRefusal(
                EntryJumpDomainRefusal8616.APPLICATION_INPUT_STALE.value,
                "native scope or source surface changed during "
                "application admission",
                None,
            ),
        ),
    )


@cython.ccall
def _application_stale_detail_8616(
    artifact: IRFunctionArtifact,
    proof: EntryJumpDomainProof8616,
    binding: EntryJumpDomainSourceBinding8616,
    invocation_scope: object,
    near_call_scope: object,
    seal: _ApplicationSealTiming8616,
) -> object:
    """First refused input check, in order, else the admission callback.

    Scope identity, root consistency, and block census run at entry under
    both seal timings; only the full scope authentication and the digest
    recomputation are timing-dependent — ``EAGER`` runs them here and
    ``FINAL`` defers them to the post-callback seal.
    """
    if near_call_scope is not proof.near_call_scope or (
        near_call_scope is not None and (
            invocation_scope is not None
            or (
                seal is _ApplicationSealTiming8616.EAGER
                and not authenticate_near_call_jump_scope_8616(
                    near_call_scope,
                    project=near_call_scope.project,
                    artifact=artifact,
                )
            )
        )
    ):
        return "conditional near-call proof requires its identical authenticated scope"
    if operator.ne(binding.function_addr, proof.function_addr):
        return (
            f"proof root 0x{proof.function_addr:x} is inconsistent with "
            f"its recorded binding root 0x{binding.function_addr:x}"
        )
    if operator.ne(artifact.function_addr, binding.function_addr):
        return (
            f"consuming artifact root 0x{artifact.function_addr:x} does "
            f"not match the proved function root "
            f"0x{binding.function_addr:x}"
        )
    if operator.ne(binding.block_count, len(artifact.blocks)) or (
        seal is _ApplicationSealTiming8616.EAGER
        and operator.ne(binding.digest, _timed_source_digest_8616(artifact))
    ):
        return (
            "supplied blocks do not recompute the proof's recorded "
            "source binding"
        )
    return _timed_admission_failure_8616(
        proof, artifact.function_addr, artifact.blocks, invocation_scope,
    )


@cython.ccall
def _debug_step_started_8616() -> cython.double:
    """Arm the replay-step debug clock, or return ``0.0`` without ``INERTIA_DEBUG_TIMING``."""
    if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
        import time

        return time.perf_counter()
    return 0.0


@cython.ccall
def _debug_step_elapsed_8616(step: object, started: cython.double) -> None:
    """Print one replay-step timing line when the debug clock is armed."""
    if started > 0.0:
        import sys
        import time

        print(f"[app-dbg] {step} ({time.perf_counter() - started:.3f}s)", file=sys.stderr, flush=True)


@cython.ccall
def _timed_source_digest_8616(artifact: IRFunctionArtifact) -> object:
    """Recompute the source binding digest, timed under the debug clock."""
    started = _debug_step_started_8616()
    digest = _source_digest_8616(artifact.function_addr, artifact.blocks)
    _debug_step_elapsed_8616("source_digest", started)
    return digest


@cython.ccall
def _timed_admission_failure_8616(
    proof: EntryJumpDomainProof8616,
    root: cython.longlong,
    artifact_blocks: object,
    invocation_scope: Real16InvocationDomain8616 | None,
) -> object:
    """Check the published edges against their pending transfers, timed under the debug clock."""
    started = _debug_step_started_8616()
    failure = _application_admission_failure_8616(proof, root, artifact_blocks, invocation_scope)
    _debug_step_elapsed_8616("admission_failure", started)
    return failure


@cython.ccall
def _timed_requested_calls_8616(
    artifact: IRFunctionArtifact, proof: EntryJumpDomainProof8616,
    patched: object, near_call_scope: object, projection_mode: EntryProjectionMode8616,
    seal: _ApplicationSealTiming8616, invocation_scope: object,
) -> object:
    """Run the outgoing-CALL admission census, timed under the debug clock."""
    started = _debug_step_started_8616()
    calls = _requested_application_calls_8616(
        artifact, proof, patched, near_call_scope, projection_mode, seal, invocation_scope,
    )
    _debug_step_elapsed_8616("requested_calls", started)
    return calls


def _materialize_terminal_jumps_8616(
    artifact: IRFunctionArtifact, admitted: tuple[AdmittedTerminalJump8616, ...],
) -> tuple[IRBlock, ...]:
    """Apply already authenticated edges to their IR instructions and block refusals."""
    admitted_by_block = {jump.block_addr: jump for jump in iter(admitted)}
    patched: list[IRBlock] = []
    for block in artifact.blocks:
        jump = admitted_by_block.get(block.addr)
        if jump is None:
            patched.append(block)
            continue
        instrs = tuple(
            replace(
                instr,
                args=(IRValue(MemSpace.CONST, const=jump.target, size=4),),
            )
            if instr.op == "JMP" and operator.eq(instr.addr, jump.head)
            # CALL proof bindings require a distinct effective instruction.
            # Other unchanged instructions can retain their shared identity.
            else replace(instr) if instr.op == "CALL" else instr
            for instr in iter(block.instrs)
        )
        patched.append(IRBlock(
            addr=block.addr,
            instrs=instrs,
            refusals=tuple(
                refusal for refusal in iter(block.refusals)
                if not (
                    operator.eq(refusal.kind, TerminalJumpRefusalReason8616
                    .SELECTOR_WINDOW_UNPROVED.value)
                    and operator.eq(refusal.block_addr, block.addr)
                )
            ),
            successor_addrs=tuple(sorted(
                set(block.successor_addrs) | {jump.target}
            )),
        ))
    return tuple(patched)


def _apply_entry_jump_domain_core_8616(
    artifact: IRFunctionArtifact, proof: EntryJumpDomainProof8616,
    *, invocation_scope: Real16InvocationDomain8616 | None,
    near_call_scope: NearCallJumpScope8616 | None,
    projection_mode: EntryProjectionMode8616,
    seal: _ApplicationSealTiming8616,
) -> EntryJumpDomainApplication8616:
    """Run the shared application admission under one seal timing.

    ``EAGER`` reproduces the standalone public application exactly: the
    complete near-call scope authentication and source-digest comparison
    run at entry. ``FINAL`` is reserved for the owner's staged synchronous
    prove/apply operation: scope identity and the cheap binding checks
    still run at entry, but the full authentication and a fresh digest
    against the proof's original ``source_binding`` are deferred until
    after ``_application_admission_failure_8616`` and the outgoing-call
    admission solver — a source surface moved inside those callbacks is
    caught by the seal instead of publishing a stale application.
    """
    stale_detail: object
    raw_calls = sum(instruction.op == "CALL" for block in iter(artifact.blocks) for instruction in iter(block.instrs))
    unproved_call_stats = EntryJumpDomainStats8616(raw_calls, 0, 0, 0, raw_calls)
    binding = proof.source_binding
    pins = _ApplicationInputPins8616(
        binding, binding.digest, artifact.function_addr, proof.admitted, near_call_scope,
    )
    stale_detail = _application_stale_detail_8616(
        artifact, proof, binding, invocation_scope, near_call_scope, seal,
    )
    if stale_detail is not None:
        return EntryJumpDomainApplication8616(
            status=EntryJumpDomainApplicationStatus8616.STALE_INPUT,
            call_target_status=ScopedCallTargetStatus8616.STALE_SOURCE,
            call_target_stats=unproved_call_stats,
            blocks=artifact.blocks,
            applied=(),
            refusals=(
                IRRefusal(
                    EntryJumpDomainRefusal8616.APPLICATION_INPUT_STALE.value,
                    stale_detail,
                    None,
                ),
            ),
        )
    if not proof.admitted and not raw_calls:
        if seal is _ApplicationSealTiming8616.FINAL and (
            _final_application_seal_refused_8616(
                artifact, proof, pins,
            )
        ):
            return _stale_sealed_application_8616(
                artifact, unproved_call_stats,
            )
        return EntryJumpDomainApplication8616(
            status=EntryJumpDomainApplicationStatus8616.EMPTY,
            call_target_stats=unproved_call_stats,
            blocks=artifact.blocks,
            applied=(),
            refusals=(),
        )
    patched = _materialize_terminal_jumps_8616(artifact, proof.admitted)
    calls = _timed_requested_calls_8616(
        artifact, proof, tuple(patched), near_call_scope, projection_mode, seal, invocation_scope,
    )
    if calls is ScopedCallTargetStatus8616.STALE_SOURCE:
        return EntryJumpDomainApplication8616(
            EntryJumpDomainApplicationStatus8616.STALE_INPUT, artifact.blocks, (),
            (IRRefusal(EntryJumpDomainRefusal8616.CS_IDENTITY_MISMATCH.value,
                       "outgoing callsite source changed during admission", None),),
            call_target_status=ScopedCallTargetStatus8616.STALE_SOURCE,
            call_target_stats=unproved_call_stats,
        )
    if seal is _ApplicationSealTiming8616.FINAL and (
        _final_application_seal_refused_8616(
            artifact, proof, pins,
        )
    ):
        return _stale_sealed_application_8616(artifact, unproved_call_stats)
    admitted_calls = calls if isinstance(calls, tuple) else ()
    call_stats = EntryJumpDomainStats8616(
        raw_calls, raw_calls if isinstance(calls, tuple) else 0,
        len(admitted_calls), len(admitted_calls),
        0 if projection_mode is EntryProjectionMode8616.CONTROL_ONLY else raw_calls - len(admitted_calls),
    )
    return EntryJumpDomainApplication8616(
        status=(EntryJumpDomainApplicationStatus8616.APPLIED if proof.admitted
                else EntryJumpDomainApplicationStatus8616.EMPTY),
        blocks=tuple(patched),
        applied=proof.admitted,
        refusals=(),
        invocation_scope=proof.invocation_scope,
        near_call_scope=proof.near_call_scope,
        call_targets=admitted_calls,
        call_target_stats=call_stats,
        call_target_status=(ScopedCallTargetStatus8616.ADMITTED
                            if isinstance(calls, tuple) else calls),
    )


@cython.ccall
def _staged_near_call_entry_domain_8616(
    artifact: IRFunctionArtifact,
    evidence_by_block: Mapping[cython.longlong, TerminalJumpEvidence8616],
    *,
    project: object | None,
    near_call_scope: NearCallJumpScope8616,
    budget: EntryJumpDomainBudget8616 | None = None,
    call_preservations: object = (),
    invocation_resolver: Callable[
        [int], Real16InvocationDomain8616 | None
    ] | None = None,
    projection_mode: EntryProjectionMode8616 = EntryProjectionMode8616.CONTROL_ONLY,
) -> _SealedEntryJumpDomain8616:
    """Prove then admit one near-call scope in a single synchronous stage.

    The initial full scope authentication still runs inside the proof
    before any fixpoint work. The proof's final scope authentication and
    source-digest comparison are deferred — privately to this operation —
    into the application core's ``FINAL`` seal, which re-authenticates the
    complete native scope and recomputes the digest against the proof's
    original ``source_binding`` only after every application callback and
    solver has run. The intermediate proof is therefore never published
    unsealed: the returned pair is the operation's only product, and a
    refused seal surfaces as the application's typed ``STALE_INPUT``
    non-result. Public standalone prove/apply routes are unchanged.
    """
    proof = _prove_entry_jump_domains_8616(
        artifact,
        evidence_by_block,
        project=project,
        budget=budget,
        call_preservations=call_preservations,
        invocation_resolver=invocation_resolver,
        near_call_scope=near_call_scope,
        defer_near_call_final_seal=True,
    )
    application = _apply_entry_jump_domain_core_8616(
        artifact,
        proof,
        invocation_scope=None,
        near_call_scope=near_call_scope,
        projection_mode=projection_mode,
        seal=_ApplicationSealTiming8616.FINAL,
    )
    return _SealedEntryJumpDomain8616(proof=proof, application=application)
