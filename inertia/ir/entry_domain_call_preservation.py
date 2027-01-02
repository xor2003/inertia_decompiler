# cython: language_level=3, infer_types=True
"""Importer-time direct-CALL CS-preservation evidence for the entry-domain proof.

Layer: IR.
Responsibility: bind one reachable CALL inside a not-yet-registered in-flight
caller artifact to exact source-bound evidence so the entry-jump-domain proof
may retain ``cs`` identity across the call boundary. The caller side binds by
exact artifact, block, and instruction object identity plus the caller's exact
frontend boundary — an in-flight artifact cannot produce
``IRBoundaryCoverageResult8616`` for itself because the registry publication
finishes only after this proof runs. Every other obligation reuses the
existing owners unchanged: the decoded direct-callsite index, the
Semantics-owned symbolic operand binding (or an exact full-width CONST
operand), the registered callee artifact's boundary coverage, and the callee
segment-effect closure whose retained state census admits a non-leaf callee
only when every nested callsite carries one bound complete
``SegmentCallPreservationResult8616``. Calls lacking the whole chain keep the
default CALL_ON_PATH refusal; nothing here guesses targets, repairs operands,
or infers return behavior.

A universal request (``invocation_scope=None``) keeps the registry/publishing
callee route unchanged. A scoped request authenticates its consuming
entry through its route before admitting the selected surface: a coverage-bound entry binds the
identical registered artifact, while a chain-bound entry owns an in-flight raw
surface resolved only through the frozen scoped owners — raw bundle import,
scoped view, scoped coverage — and never through the publishing importer. The
identical entry is carried into every nested CALL proof as a per-callsite
premise re-derived by the source-bound premise owner, and conditional results
stay in the scope-keyed pool, never the universal caches.
Owns typed Value, Address, Condition, instruction facts, and lossless
normalization.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import builtins
import dataclasses
import operator
import typing
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import field, replace
from enum import StrEnum
from functools import partial
from typing import TYPE_CHECKING, Protocol, cast

import cython
from capstone import CS_ERR_DETAIL, CsError

from inertia.frontend.x86_16.declared_function_entry import (
    DeclaredFunctionEntryAdmission8616,
    DeclaredFunctionEntrySpec8616,
)
from inertia.frontend.x86_16.frontend_boundary_transport import (
    capture_function_boundary_8616,
    restore_function_boundary_8616,
)
from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    DecodedDirectCallsite8616,
    DecodedDirectCallsiteIndex8616,
    DecodedDirectCallsiteIndexStats8616,
    DecodedFarCallTarget8616,
    DirectCallTargetResolver8616,
    build_boundary_direct_callsite_index_8616,
    decoded_callsite_index_for_boundary_8616,
    registered_decoded_callsite_index_8616,
)
from inertia.frontend.x86_16.frontend_function_boundary import (
    ExactFunctionRangeBoundary8616,
    exact_function_range_boundary_8616,
    mapped_entry_function_boundary_8616,
)
from inertia.frontend.x86_16.frontend_local_call_evidence import local_call_frame_evidence_8616
from inertia.frontend.x86_16.frontend_near_return_continuation import (
    NearCallFramePremise8616,
    prove_near_call_frame_premise_8616,
)

from .core import IRBlock, IRFunctionArtifact, IRInstr, IRValue, MemSpace, SegmentOrigin
from .direct_evidence_deadline import (
    active_direct_evidence_deadline_8616 as _owner_active_direct_evidence_deadline_8616,
)
from .direct_evidence_deadline import (
    deadline_reached_8616,
    direct_evidence_deadline_scope_8616,
)
from .direct_evidence_deadline import (
    direct_evidence_deadline_expired_8616 as _owner_direct_evidence_deadline_expired_8616,
)
from .function_ir_registry import (
    FunctionIRArtifactFailure8616,
    FunctionIRArtifactVerdict8616,
    publish_function_ir_artifact_8616,
    registered_function_ir_artifact_8616,
)
from .ir_boundary_cfg import (
    IRBoundaryCoverageFailure8616,
    IRBoundaryCoverageResult8616,
    prove_ir_boundary_coverage_8616,
)
from .native_import_surface_cache import native_boot_blocker_8616, pin_native_boot_blocker_8616
from .near_return_continuation_view import (
    NEAR_RETURN_CONTINUATION_PENDING_KIND_8616,
    prove_scoped_near_return_continuation_view_8616,
)
from .raw_boot_blocked_prefix import (
    RawBootBlockedPrefix8616,
    raw_boot_blocked_prefix_matches_8616,
    retain_raw_boot_blocked_prefix_8616,
)
from .raw_boot_native_surface_cache import (
    RawBootNativeSurfaceCache8616,
    request_raw_boot_native_import_8616,
)
from .real16_declared_interrupt8616 import DeclaredInterruptService8616
from .segment_call_preservation import (
    SegmentCallPreservationFailure8616,
    SegmentCallPreservationResult8616,
    prove_segment_call_preservation_8616,
    segment_call_dependency_traversal_scope_8616,
)
from .segment_effect_closure import (
    SegmentEffectClosureResult8616,
    prove_segment_effect_closure_8616,
)
from .segment_state import SegmentStateArtifact, build_x86_16_segment_state_artifact
from .segment_state_transfer import SEGMENT_REGISTERS, SegmentRestoreSource

if not TYPE_CHECKING:
    CompilerHelperEvidence8616 = typing.TypeVar("CompilerHelperEvidence8616")
    DeclaredSegmentInvariant = typing.TypeVar("DeclaredSegmentInvariant")
    DeclaredSelectorCallsite8616 = typing.TypeVar("DeclaredSelectorCallsite8616")
    DirectNearCallTargetBinding8616 = typing.TypeVar("DirectNearCallTargetBinding8616")
Real16CallChainLink8616 = typing.TypeVar("Real16CallChainLink8616")
if not TYPE_CHECKING:
    Real16CallInvocation8616 = typing.TypeVar("Real16CallInvocation8616")
Real16EnclosedEntryLink8616 = typing.TypeVar("Real16EnclosedEntryLink8616")
if not TYPE_CHECKING:
    Real16InvocationDomain8616 = typing.TypeVar("Real16InvocationDomain8616")
    ScopedFunctionIRView8616 = typing.TypeVar("ScopedFunctionIRView8616")
    ScopedIndirectTargetView8616 = typing.TypeVar("ScopedIndirectTargetView8616")
    ScopedNearReturnContinuationView8616 = typing.TypeVar("ScopedNearReturnContinuationView8616")
    _DeclaredInvocationConstruction8616 = typing.TypeVar("_DeclaredInvocationConstruction8616")
_PreparedCall8616 = typing.TypeVar("_PreparedCall8616")

if TYPE_CHECKING:
    from inertia.semantics.compiler_helpers import CompilerHelperEvidence8616
    from inertia.semantics.direct_near_call_target_binding import (
        DirectNearCallTargetBinding8616,
    )

    from .declared_selector_invariant import DeclaredSegmentInvariant, DeclaredSelectorCallsite8616
    from .near_return_continuation_view import ScopedNearReturnContinuationView8616
    from .real16_invocation_domain import (
        DeclaredFunctionEntryLink8616,
        GuardedCallReturn8616,
        Real16CallInvocation8616,
        Real16InvocationDomain8616,
        _DeclaredInvocationConstruction8616,
    )
    from .scoped_function_ir_view import ScopedFunctionIRView8616
    from .scoped_indirect_target_view import ScopedIndirectTargetView8616

__all__ = [
    "EntryDomainCallPreservation8616",
    "EntryDomainCallPreservationFailure8616",
    "Real16InvocationSource8616",
    "collect_entry_domain_call_preservations_8616",
    "direct_evidence_deadline_expired_8616",
    "direct_evidence_deadline_scope_8616",
    "entry_domain_caller_boundary_8616",
    "entry_domain_invocation_premise_8616",
    "install_real16_invocation_source_8616",
    "prove_entry_domain_call_preservation_8616",
]

_CS_REGISTER_8616 = "cs"

# Deterministic recursion bounds for nested-callee closure resolution. The
# census traversal the proofs themselves consume is owned and bounded by
# ``segment_call_preservation``; these bounds only govern how many distinct
# callee closures this owner resolves while assembling one caller's evidence.
_ENTRY_DOMAIN_CALLEE_MAX_DEPTH_8616 = 16
_ENTRY_DOMAIN_CALLEE_MAX_RESOLUTIONS_8616 = 64

# Upper bound on the padding prefix between an encoded call target and the
# resolver's canonical callee identity. The window is re-verified byte by
# byte on every consumption, never inherited as a claim.
_CALL_PADDING_WINDOW_MAX_8616 = 0x100

# Deterministic recursion bounds for caller-domain premise resolution. One
# premise chain may recurse through boot, chained, and enclosed-entry
# parents; ``_ENTRY_PREMISE_MAX_DEPTH_8616`` bounds the chain length (same
# magnitude as the domain's replay bound) and
# ``_ENTRY_PREMISE_MAX_RESOLUTIONS_8616`` bounds the aggregate registered
# functions examined across one request tree.
_ENTRY_PREMISE_MAX_DEPTH_8616 = 16
_ENTRY_PREMISE_MAX_RESOLUTIONS_8616 = 64


class EntryDomainCallPreservationFailure8616(StrEnum):
    """Typed reasons an in-flight caller CALL cannot carry CS preservation."""

    CALLER_BINDING_MISMATCH = "entry_domain_call_caller_binding_mismatch"
    CALLSITE_UNPROVEN = "entry_domain_call_callsite_unproven"
    TARGET_MISMATCH = "entry_domain_call_target_mismatch"
    SELECTOR_WINDOW_UNPROVED = "entry_domain_call_selector_window_unproved"
    CALLEE_UNRESOLVED = "entry_domain_call_callee_unresolved"
    CALLEE_INCOMPLETE = "entry_domain_call_callee_incomplete"
    DEPENDENCY_UNPROVEN = "entry_domain_call_dependency_unproven"
    BUDGET_EXHAUSTED = "entry_domain_call_budget_exhausted"
    RETRY_DEFERRED = "entry_domain_call_retry_deferred"
    CS_NOT_PRESERVED = "entry_domain_call_cs_not_preserved"
    ACCOUNTING_INCOMPLETE = "entry_domain_call_accounting_incomplete"


class _DecodedCallsiteInstruction8616(Protocol):
    """Third-party decoded instruction surface consumed for callsite lookup."""

    address: object


class _CalleeImportSurface8616(Protocol):
    """Project-owned in-flight marker for importer-time callee imports.

    An on-demand callee import re-enters ``build_x86_16_ir_function_artifact``
    while the caller artifact is still in flight; the marker set records which
    callee addresses are mid-import so a cyclic call chain refuses instead of
    recursing, and the depth counter bounds acyclic import nesting.
    """

    _inertia_entry_domain_callee_imports_8616: object
    _inertia_entry_domain_callee_import_depth_8616: cython.longlong


class _LoaderMemory8616(Protocol):
    """Third-party loader byte surface for the proven NOP-prefix window."""

    def load(self, addr: cython.longlong, size: cython.longlong) -> object:
        """Read mapped bytes at one linear coordinate."""
        ...


class _LoaderSurface8616(Protocol):
    """Third-party loader surface exposing the mapped byte view."""

    memory: _LoaderMemory8616


class _MappedProject8616(Protocol):
    """Project boundary consumed only for mapped byte verification."""

    loader: _LoaderSurface8616


class _DecodedBlock8616(Protocol):
    """Third-party block projection consumed only at the frontend boundary."""

    addr: cython.longlong
    capstone: object


class _CapstoneDisassembly8616(Protocol):
    """Third-party decoded instruction sequence for one decoded block."""

    insns: object


@cython.dataclasses.dataclass()
class _CalleeResolution8616:
    """Bounded resolution session shared across one request's import tree.

    One root collection mints exactly one session; nested importer
    invocations join it through the project-owned slot instead of minting a
    fresh budget, so ``remaining`` bounds the aggregate resolutions spent
    across the whole call tree — siblings, failed imports, and nested
    collections included. A direct-address caller may attach its existing
    absolute deadline; nested imports inherit the same timestamp.
    """

    resolver: DirectCallTargetResolver8616
    in_flight: frozenset[cython.longlong] = frozenset()
    remaining: cython.longlong = _ENTRY_DOMAIN_CALLEE_MAX_RESOLUTIONS_8616
    deadline: float | None = None
    # Retained per-callee callsite proofs keyed by the resolved callee head.
    # Each entry is populated only after that callee's whole closure proved
    # complete, so a reused record is closed acyclic dependency evidence —
    # never a partial or still-in-flight claim. Reuse binds the identical
    # artifact object the registry-first resolution returns, so unregistered
    # in-flight artifacts can never collide across separate imports.
    retained: object = field(default_factory=dict)
    # Retained complete callee closures keyed by callee head. A closure is
    # callsite-independent complete evidence (coverage + state + census);
    # retaining it collapses the repeated transitive resolution of a shared
    # callee across every callsite in the session. Populated only after
    # ``closure.complete``, so in-flight and cyclic entries never appear.
    retained_closures: object = field(
        default_factory=dict
    )
    scoped_closures: object = field(default_factory=dict)


class _CalleeResolutionSurface8616(Protocol):
    """Project-owned slot carrying the active request resolution session."""

    _inertia_entry_domain_call_resolution_8616: object


@cython.ccall
def _resolution_hold_depth_8616(surface: _CalleeResolutionSurface8616) -> cython.longlong:
    """Return the active synchronous-preparation hold depth, if any."""
    try:
        depth = surface._inertia_entry_domain_resolution_hold_8616
    except AttributeError:
        return 0
    return depth if type(depth) is int and depth > 0 else 0


@contextmanager
def entry_domain_call_resolution_scope_8616(project: object) -> Iterator[None]:
    """Hold the first root resolution session across one synchronous preparation.

    Each root collection otherwise drops its session in a ``finally``, so the
    preparation's next round re-proves every shared callee closure from a
    fresh budget. Inside this scope the first root session stays installed
    and later collections join it: the aggregate resolution budget and
    deadline remain bounded, and every retained-closure hit still re-binds
    through ``_retained_closure_bound_8616``'s full dependency revalidation —
    no verdict is trusted from storage. The session is dropped at scope exit;
    nothing survives the request.
    """
    surface = cast(_CalleeResolutionSurface8616, project)
    prior_depth = _resolution_hold_depth_8616(surface)
    surface._inertia_entry_domain_resolution_hold_8616 = prior_depth + 1
    try:
        yield
    finally:
        if prior_depth == 0:
            surface._inertia_entry_domain_resolution_hold_8616 = 0
            surface._inertia_entry_domain_call_resolution_8616 = None
        else:
            surface._inertia_entry_domain_resolution_hold_8616 = prior_depth


@cython.dataclasses.dataclass()
class _PremiseResolution8616:
    """Bounded resolution session shared across one premise request tree.

    One root collection or standalone premise request mints one session; nested premise
    resolutions reached through record collection re-entries join it
    through the project-owned slot instead of minting a fresh budget, so
    ``remaining`` bounds the aggregate registered-head resolutions spent
    across the whole recursion — enclosing-surface retries included.
    ``in_flight`` records the head identities currently being resolved so
    a cyclic caller graph refuses instead of recursing without bound. A
    direct request's absolute deadline is inherited by this same session.
    """

    in_flight: frozenset[cython.longlong] = frozenset()
    remaining: cython.longlong = _ENTRY_PREMISE_MAX_RESOLUTIONS_8616
    deadline: float | None = None
    blocked_prefixes: dict[tuple[int, int], RawBootBlockedPrefix8616] = field(default_factory=dict)
    blocked_prefix_reuse_count: cython.longlong = 0
    # One inventory traversal per deferred request in this premise tree.
    # No refusal or source authority is cached across root requests.
    attempted_intake: object | None = None
    boot_parents: dict[tuple[int, int], tuple[Real16InvocationSource8616, Real16InvocationDomain8616]] = field(default_factory=dict)
    native_imports: RawBootNativeSurfaceCache8616 = field(default_factory=RawBootNativeSurfaceCache8616)


class _PremiseResolutionSurface8616(Protocol):
    """Project-owned slot carrying the active premise resolution session."""

    _inertia_entry_domain_premise_resolution_8616: object


class _CallCollectionPhase8616(StrEnum):
    """Which staged collection pass a callsite proof is serving.

    ``RECORD_POOL`` is the collector's first pass, run while the caller's
    own record pool is still being assembled: a selector-window binding
    refusal keeps its typed binding and defers the caller-domain premise
    census to the second pass instead of paying a deep caller import that
    has no complete pool to consume. ``COMPLETE`` is the standalone
    contract — the premise leg is always attempted — and the collector's
    second pass, which supplies the assembled pool. ``DECLARED_CALLEE``
    retries an incomplete body whose target already proved, using an explicit
    caller entry and that same complete pool; it grants no callee authority.
    """

    RECORD_POOL = "record_pool"
    COMPLETE = "complete"
    DECLARED_CALLEE = "declared_callee"


@dataclasses.dataclass(frozen=True, )
class EntryDomainCallPreservation8616:
    """Bound CS-preservation evidence for one in-flight caller callsite.

    The retained chain is the whole certificate: consumption revalidates it
    end to end instead of trusting this record's verdict. ``artifact``,
    ``block``, and ``instruction`` are exact object identities into the
    caller surface the entry-domain proof consumes; ``entry`` is the decoded
    native callsite index entry; ``binding`` is the Semantics-owned symbolic
    operand binding when the operand is not an exact full-width constant;
    ``callee`` is the callee's complete segment-effect closure over the
    registered artifact and closed boundary coverage. A byte-matched
    stack-probe helper cannot produce a RET-based closure (its returning
    tail is ``jmp cx``); ``helper_evidence`` then retains the binary-proven
    template identity that certifies segment preservation on its only
    returning path, and ``callee`` stays ``None``.
    """

    artifact: IRFunctionArtifact
    boundary: ExactFunctionRangeBoundary8616
    block: IRBlock
    instruction: IRInstr
    index: DecodedDirectCallsiteIndex8616
    entry: DecodedDirectCallsite8616 | None
    callee: SegmentEffectClosureResult8616 | None
    binding: DirectNearCallTargetBinding8616 | None
    callsite_addr: cython.longlong
    target_addr: int | None
    failure: EntryDomainCallPreservationFailure8616 | None
    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    invocation_scope: Real16InvocationDomain8616 | None = None
    selector_binding: DeclaredSelectorCallsite8616 | None = None
    helper_evidence: CompilerHelperEvidence8616 | None = None
    guarded_return: GuardedCallReturn8616 | None = None

    @property
    def selector_projection(self) -> DeclaredSelectorCallsite8616 | None:
        """Derive the single selector premise from the record or operand binding."""
        if self.selector_binding is not None:
            return self.selector_binding
        return None if self.binding is None else self.binding.selector_binding

    @property
    def selector_scope(self) -> DeclaredSegmentInvariant | None:
        """Retain the distinct declared-selector premise without universalizing it."""
        projection: object
        projection = self.selector_projection
        return None if projection is None else projection.scope

    def complete_for_selector(self, scope: DeclaredSegmentInvariant) -> cython.bint:
        """Consume only selector effects under the identical declared certificate."""
        projection: object
        from .declared_selector_invariant import consume_declared_selector_callsite_8616

        projection = self.selector_projection
        if projection is None:
            return False
        if (projection.scope is not scope or projection.block is not self.block
                or projection.instruction is not self.instruction):
            return False
        if (operator.ne(projection.callsite_addr, self.callsite_addr) or operator.ne(projection.target_addr, self.target_addr)
                or self.invocation_scope is not None):
            return False
        if self.binding is not None and self.binding.selector_binding is not projection:
            return False
        if _preservation_failure_8616(self) is not None:
            return False
        if self.callee is None:
            return True  # The CS-only branch consumed the complete dependency batch last.
        # The symbolic operand owner consumes this identical projection last,
        # after callee/coverage callbacks. Only pure CS projection follows it.
        # A CONST operand bypasses binding validation and needs its own consume.
        operand = self.instruction.args[0] if self.instruction.args else None
        if isinstance(operand, IRValue) and operand.space is not MemSpace.CONST:
            return True
        return consume_declared_selector_callsite_8616(self.boundary.project, projection)

    def preserved_registers_for_selector(self, scope: DeclaredSegmentInvariant) -> object:
        """Project segment preservation without transporting caller GP/SP/memory."""
        if not self.complete_for_selector(scope):
            return ()
        return ("cs",) if self.callee is None else _callee_preserved_registers_8616(self.callee)

    @property
    def required_scope(self) -> Real16InvocationDomain8616 | None:
        """Return the entry scope a consumer must authenticate, or ``None``.

        Conditional evidence names exactly one required entry provenance:
        the explicitly retained ``invocation_scope`` wins; otherwise the
        caller-domain premise the Semantics binding consumed to discharge
        this callsite's target. Universal evidence requires both this result
        and ``selector_scope`` to be absent.
        """
        required: object
        required = self.invocation_scope
        if required is None and self.binding is not None and self.binding.invocation is not None:
            required = self.binding.invocation.premise
        return required

    @property
    def complete(self) -> cython.bint:
        """Revalidate the retained evidence chain under one bounded traversal."""
        return self.complete_for(None)

    def complete_for(self, invocation_scope: Real16InvocationDomain8616 | None) -> cython.bint:
        """Consume conditional preservation only under its authenticated entry."""
        required: object
        from .real16_invocation_domain import same_real16_entry_scope_8616

        if self.guarded_return is not None:
            from .guarded_call_projection import guarded_return_current_8616

            return guarded_return_current_8616(self, invocation_scope)
        if self.selector_projection is not None:
            if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
                import sys as _sys
                print(f"[cf-dbg] site={self.callsite_addr:#x} complete_for=False selector_projection", file=_sys.stderr, flush=True)
            return False
        with segment_call_dependency_traversal_scope_8616():
            required = self.required_scope
            defer_self = required is not None and invocation_scope is required
            if required is not None and not defer_self and not same_real16_entry_scope_8616(invocation_scope, required):
                if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
                    import sys as _sys
                    print(f"[cf-dbg] site={self.callsite_addr:#x} complete_for=False scope_mismatch", file=_sys.stderr, flush=True)
                return False
            _pf = _preservation_failure_8616(self)
            if __debug__ and _pf is not None and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
                import sys as _sys
                print(f"[cf-dbg] site={self.callsite_addr:#x} complete_for=False failure={_pf} callee={self.callee is not None}", file=_sys.stderr, flush=True)
            # Exact identity still requires authentication. Check it after
            # the child has freshly replayed its parent in this traversal.
            return _pf is None and (
                not defer_self or same_real16_entry_scope_8616(invocation_scope, required)
            )

    @property
    def preserved_registers(self) -> object:
        """Project segment identities shared by callee entry and all RET exits."""
        return self.preserved_registers_for(None)

    def preserved_registers_for(
        self, invocation_scope: Real16InvocationDomain8616 | None,
    ) -> object:
        """Project retained effects under the separately authenticated domain."""
        if not self.complete_for(invocation_scope):
            return ()
        if self.guarded_return is not None:
            return ("cs",)
        if self.callee is None:
            # The matched probe template writes no segment register.
            return SEGMENT_REGISTERS if self.helper_evidence is not None else ()
        return _callee_preserved_registers_8616(self.callee)

    def to_dict(self) -> dict[str, object]:
        """Serialize the callsite evidence record for diagnostics."""
        return {
            "callsite_addr": self.callsite_addr,
            **({"guarded_return": dataclasses.asdict(self.guarded_return)} if self.guarded_return is not None else {}),
            "target_addr": self.target_addr,
            "block_addr": self.block.addr,
            "failure": None if self.failure is None else self.failure.value,
            "binding_refusal": (
                self.binding.to_dict()
                if self.binding is not None and self.binding.failure is not None
                else None
            ),
            "preserved_registers": list(self.preserved_registers),
            "complete": self.complete,
            "selector_entry": None if self.selector_scope is None else self.selector_scope.declared_entry,
            "helper": (
                None if self.helper_evidence is None
                else {"name": self.helper_evidence.name,
                      "kind": self.helper_evidence.kind.value,
                      "pattern": self.helper_evidence.pattern_name}
            ),
        }


@cython.ccall
def _encoded_near_target_8616(
    entry: DecodedDirectCallsite8616,
) -> object:
    """Recover the encoded continuation and raw target from retained bytes.

    The index entry's ``target_addr`` is the canonical caller-entry identity;
    the machine encoding is the proof source. Only the unprefixed word-E8
    ``E8 rel16`` form is decoded — the same form the Semantics binding owner
    requires — so prefixed or foreign encodings yield ``None`` and the
    callsite stays refused rather than guessing a coordinate.
    """
    return entry.encoded_near_coordinates()


@cython.ccall
def _mapped_bytes_8616(project: object, addr: cython.longlong, size: cython.longlong) -> object:
    """Load exactly ``size`` mapped bytes or ``None`` for an unmapped span."""
    try:
        memory = cast(_MappedProject8616, project).loader.memory
        raw = memory.load(addr, size)
    except (AttributeError, KeyError, TypeError):
        return None
    data = bytes(raw)
    return data if operator.eq(len(data), size) else None


def _callsite_window_8616(
    project: object, entry: DecodedDirectCallsite8616,
) -> object:
    """Recompute the proven callee coordinates for one decoded callsite.

    Returns ``(next_addr, raw_target, candidates)``: the encoded continuation
    and full-width raw target recovered from the entry's retained native
    bytes, plus the ordered callee addresses that may carry the proven
    artifact. The canonical resolver target is tried first — it matches the
    identity the contract stage binds — and is admitted only when the
    executed prefix between raw and canonical is a proven single-byte-NOP
    window, the same standard ``CallerEntryIdentity8616`` enforces; padding
    bytes that trap or write state are not evidence. The raw encoding target
    always remains a candidate because its artifact decodes the exact bytes
    the call lands on, prefix included.
    """
    encoded: object
    prefix: object
    encoded = _encoded_near_target_8616(entry)
    canonical = entry.target_addr
    if encoded is None or type(canonical) is not int or canonical < 0:
        return None
    next_addr, raw_target = encoded
    if raw_target == canonical:
        return next_addr, raw_target, (raw_target,)
    window = canonical - raw_target
    if not 0 < window <= _CALL_PADDING_WINDOW_MAX_8616:
        return next_addr, raw_target, (raw_target,)
    prefix = _mapped_bytes_8616(project, raw_target, window)
    if prefix is not None and all(byte == 0x90 for byte in iter(prefix)):
        return next_addr, raw_target, (canonical, raw_target)
    return next_addr, raw_target, (raw_target,)


@cython.ccall
def _callee_imports_in_flight_8616(project: object) -> object:
    """Return the project-owned set of in-flight on-demand callee imports."""
    surface = cast(_CalleeImportSurface8616, project)
    try:
        imports = surface._inertia_entry_domain_callee_imports_8616
    except AttributeError:
        imports = set()
        surface._inertia_entry_domain_callee_imports_8616 = imports
    if not isinstance(imports, set):
        raise TypeError("entry-domain callee import marker must be a set")
    return imports


@cython.ccall
def _callee_import_depth_8616(project: object) -> cython.longlong:
    """Return the project-owned depth of nested on-demand callee imports."""
    surface = cast(_CalleeImportSurface8616, project)
    try:
        depth = surface._inertia_entry_domain_callee_import_depth_8616
    except AttributeError:
        depth = 0
        surface._inertia_entry_domain_callee_import_depth_8616 = depth
    if type(depth) is not int:
        raise TypeError("entry-domain callee import depth must be an int")
    return depth


@cython.ccall
def _active_resolution_8616(project: object) -> _CalleeResolution8616 | None:
    """Return the in-flight request resolution session, if one is running."""
    resolution: object
    surface = cast(_CalleeResolutionSurface8616, project)
    try:
        resolution = surface._inertia_entry_domain_call_resolution_8616
    except AttributeError:
        return None
    if resolution is not None and type(resolution) is not _CalleeResolution8616:
        raise TypeError("entry-domain call resolution must be a typed session")
    return resolution


@cython.ccall
def _active_premise_resolution_8616(
    project: object,
) -> _PremiseResolution8616 | None:
    """Return the in-flight premise resolution session, if one is running."""
    resolution: object
    surface = cast(_PremiseResolutionSurface8616, project)
    try:
        resolution = surface._inertia_entry_domain_premise_resolution_8616
    except AttributeError:
        return None
    if resolution is not None and type(resolution) is not _PremiseResolution8616:
        raise TypeError("entry-domain premise resolution must be a typed session")
    return resolution


@cython.ccall
def _active_direct_evidence_deadline_8616(project: object) -> float | None:
    """Return the owner-computed deadline after validating active IR sessions."""
    _active_resolution_8616(project)
    _active_premise_resolution_8616(project)
    return _owner_active_direct_evidence_deadline_8616(project)


@cython.ccall
def direct_evidence_deadline_expired_8616(project: object) -> cython.bint:
    """Return whether the shared direct-evidence deadline has elapsed."""
    _active_direct_evidence_deadline_8616(project)
    return _owner_direct_evidence_deadline_expired_8616(project)


@cython.ccall
def _resolution_deadline_expired_8616(
    project: object,
    deadline: float | None,
) -> cython.bint:
    """Honor both a standalone session deadline and the shared project minimum."""
    return deadline_reached_8616(deadline) or direct_evidence_deadline_expired_8616(
        project
    )


@dataclasses.dataclass(frozen=True, )
class Real16InvocationSource8616:
    """Retained source authority for caller-domain premise construction.

    Installed on the project under
    ``_inertia_real16_invocation_source_8616`` by the caller that owns
    authentic MZ evidence (tests or the invocation-source owner). Fields:

    - ``boot`` — the retained source-bound boot object consumed by
      ``prove_real16_invocation_domain_8616``;
    - ``boot_recompute`` — the recompute authority that must reproduce an
      equal boot object before any derived number is believed;
    - ``callsite_index`` — the project-wide decoded direct-call index the
      parent-edge search consumes;
    - ``pending_targets`` — discovered call-target heads whose mapped
      boundary could not close when the index was built: typed
      obligations the consumer must keep unresolved, not silently treat
      as a closed corpus. Empty for a fully closed inventory.
    - ``declared_services`` — the explicitly declared interrupt-service
      relations bound to the declared environment this source's boot
      carries; empty for the static-header boot, which can never mint
      service authority. Every premise derived under this source
      propagates the identical tuple to its own census — conditional
      declared evidence, never a universal DOS model.
    """

    boot: object
    boot_recompute: Callable[[object], object] | None
    callsite_index: DecodedDirectCallsiteIndex8616
    pending_targets: tuple[cython.longlong, ...] = ()
    declared_services: tuple[DeclaredInterruptService8616, ...] = ()
    #: Explicit conditional application entries; never inferred caller edges.
    function_entries: tuple[DeclaredFunctionEntryAdmission8616, ...] = ()


def _function_entries_valid_8616(source: Real16InvocationSource8616) -> cython.bint:
    """Require immutable, unambiguous declarations before any source use.

    Live image and environment authentication belongs to the scoped domain
    consumer. This structural check grants no proof or execution reachability.
    """
    entries = source.function_entries
    if type(entries) is not tuple or any(
        type(entry) is not DeclaredFunctionEntryAdmission8616
        or type(entry.spec) is not DeclaredFunctionEntrySpec8616
        or type(entry.spec.entry_segment) is not int
        or type(entry.spec.entry_offset) is not int
        for entry in iter(entries)
    ):
        return False
    heads = [(entry.spec.entry_segment << 4) + entry.spec.entry_offset for entry in iter(entries)]
    return operator.eq(len(heads), len(set(heads)))


def _invocation_source_fields_valid_8616(source: Real16InvocationSource8616) -> cython.bint:
    """Validate the shared retained-source shape for installation and demand."""
    services = source.declared_services
    return (
        type(source.callsite_index) is DecodedDirectCallsiteIndex8616
        and source.boot is not None
        and _function_entries_valid_8616(source)
        and type(services) is tuple
        and all(type(service) is DeclaredInterruptService8616 for service in iter(services))
    )


class _Real16InvocationSourceHolder8616(Protocol):
    """Project slot carrying the optional invocation-source surface."""

    _inertia_real16_invocation_source_8616: Real16InvocationSource8616 | None


class _PendingStaticIntake8616(Protocol):
    """Deferred intake record installed on the project by the CLI layer.

    Cross-layer contract: ``inertia_decompiler`` owns the concrete record
    (it holds the retained MZ bytes); this reader consumes only the typed
    ``install(project)`` seam, which authenticates the retained bytes
    against the current mapped image and either installs the source or
    returns a typed refusal receipt.
    """

    def install(self, project: object) -> object:
        """Attempt the deferred intake; install the source or refuse."""
        ...


@cython.ccall
def install_real16_invocation_source_8616(
    project: object,
    source: object,
) -> None:
    """Install or clear the project's invocation-source surface.

    Only the exact typed record is accepted; ``None`` clears the slot so
    a failed collection never leaks a stale authority into later imports.
    """
    if source is not None and type(source) is not Real16InvocationSource8616:
        raise TypeError("invocation source must be a typed retained record")
    if source is not None and not _invocation_source_fields_valid_8616(source):
        raise TypeError("invocation source requires a bound index and boot")
    cast(_Real16InvocationSourceHolder8616, project)._inertia_real16_invocation_source_8616 = (
        source
    )


@cython.ccall
def _real16_invocation_source_8616(
    project: object,
) -> Real16InvocationSource8616 | None:
    """Return the project's retained invocation source, or ``None``.

    When the slot is empty, a deferred static-intake request the project
    loader retained (``_inertia_mz_static_invocation_request_8616``, the
    cross-layer CLI contract) is given exactly one demand attempt against
    the current mapped image before ``None`` is reported. The request slot
    is a dynamic boundary on the third-party angr project — an attribute
    populated by another layer — so it is probed with ``getattr`` and
    validated before use; a malformed record is a caller contract error
    and raises, never silently substitutes.
    """
    pending: object
    source: object
    surface = cast(_Real16InvocationSourceHolder8616, project)
    try:
        source = surface._inertia_real16_invocation_source_8616
    except AttributeError:
        source = None
    if source is None:
        # Dynamic boundary: the deferred intake record is authored by the
        # CLI layer and lives on the project as a plain attribute, so the
        # slot probe cannot use a typed accessor — validate before use.
        pending = getattr(
            project, "_inertia_mz_static_invocation_request_8616", None
        )
        if pending is not None:
            # The project slot is dynamic; the retained request has an owned
            # protocol. Malformed requests fail loudly at this method call.
            resolution = _active_premise_resolution_8616(project)
            if resolution is not None and resolution.attempted_intake is pending:
                return None
            cast(_PendingStaticIntake8616, pending).install(project)
            if resolution is not None:
                resolution.attempted_intake = pending
            try:
                source = surface._inertia_real16_invocation_source_8616
            except AttributeError:
                return None
    if source is not None and type(source) is not Real16InvocationSource8616:
        raise TypeError("invocation source must be a typed retained record")
    return source


@cython.ccall
def _scoped_invocation_source_8616(
    project: object,
) -> Real16InvocationSource8616 | None:
    """Demand dependency-local invocation authority from retained intake.

    Consulted only when the project-wide source is absent — the bounded
    caller inventory refused before producing one — so the demanding
    premise can still be attempted against the retained closed-caller
    census bound to the identical authenticated MZ bytes. The minted
    record is returned to this consumer only: the project-wide slot
    stays empty, the refused inventory's typed ledger stays refused, and
    the record's ``pending_targets`` obligations remain visible. A
    request record without the seam offers no scoped authority and the
    demand refuses; a non-callable seam or a mistyped return is a caller
    contract error and raises, never silently substitutes.
    """
    pending: object
    seam: object
    source: object
    # Dynamic boundary: third-party angr projects may lack the CLI adapter slot.
    pending = getattr(
        project, "_inertia_mz_static_invocation_request_8616", None
    )
    if pending is None:
        return None
    # Dynamic plugin boundary: a project-attached adapter may lack this optional seam.
    seam = getattr(pending, "scoped_invocation_source_8616", None)
    if seam is None:
        return None
    if not callable(seam):
        raise TypeError("scoped invocation source seam must be callable")
    source = seam(project)
    if source is None:
        return None
    if type(source) is not Real16InvocationSource8616 or not _invocation_source_fields_valid_8616(source):
        raise TypeError("scoped invocation source must be a typed retained record")
    return source


@cython.ccall
def _invocation_premise_source_8616(
    project: object,
) -> Real16InvocationSource8616 | None:
    """Return the source authority a caller-domain premise may consume.

    The installed project-wide source always wins; only its absence —
    the bounded inventory's budget refusal — lets the retained deferred
    intake record offer dependency-local authority over exactly the
    authenticated closed-caller census. ``None`` means no source
    authority exists under either contract and the premise demand must
    keep its default refusal.
    """
    source: object
    source = _real16_invocation_source_8616(project)
    if source is not None:
        return source
    return _scoped_invocation_source_8616(project)


@cython.ccall
def _premise_target_resolver_8616(project: object) -> object:
    """Return the shared decoded direct-target resolver for one project.

    Deferred import: the analysis owner sits outside this module's
    dependency fan-in, so it is resolved only when a premise actually
    needs to collect an enclosing or registered surface's call records.
    """
    from inertia.lowering.analysis_helpers import (
        resolve_direct_call_target_from_instruction_8616,
    )

    return partial(resolve_direct_call_target_from_instruction_8616, project)


def _surface_call_preservations_8616(
    project: object,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
) -> object:
    """Collect in-flight callsite records bound to one census surface.

    The census consumes only records carrying the identical artifact,
    block, and instruction objects it simulates, so each distinct census
    surface — a registered head's own artifact or an imported enclosing
    artifact — must be collected on its own. Collection is bounded by the
    shared callee-resolution session and refuses empty on any defect.
    """
    if not any(
        instruction.op == "CALL"
        for block in iter(artifact.blocks)
        for instruction in iter(block.instrs)
    ):
        return ()
    return collect_entry_domain_call_preservations_8616(
        project,
        artifact,
        boundary,
        direct_target_resolver=cast(
            DirectCallTargetResolver8616, _premise_target_resolver_8616(project)
        ),
    )


@cython.ccall
def _enclosing_surface_8616(
    project: object, head_addr: cython.longlong,
) -> object:
    """Resolve the exact enclosing surface rooted at a decoded edge target.

    ``head_addr`` is the row's raw decoded ``target_addr`` — the address
    the machine encoding actually lands on. The boundary must root
    exactly there and the artifact must come through the guarded native
    census import so its blocks are the identical objects the census
    re-derivation binds; anything weaker is ``None``, never a guess.
    """
    boundary: object
    from .real16_invocation_domain import real16_native_census_import_8616

    boundary = _exact_boundary_for_8616(project, head_addr)
    if boundary is None or operator.ne(boundary.addr, head_addr):
        return None
    artifact = real16_native_census_import_8616(project, boundary)
    if (
        type(artifact) is not IRFunctionArtifact
        or operator.ne(artifact.function_addr, head_addr)
    ):
        return None
    return (
        boundary,
        artifact,
        _surface_call_preservations_8616(project, artifact, boundary),
    )


@cython.ccall
def _edge_invocation_premise_8616(
    project: object,
    source: Real16InvocationSource8616,
    row: DecodedDirectCallsite8616,
    callsite_addr: cython.longlong,
    callee_artifact: IRFunctionArtifact,
    callee_boundary: ExactFunctionRangeBoundary8616,
    callee_coverage: IRBoundaryCoverageResult8616 | None,
    callee_records: object,
    resolution: _PremiseResolution8616,
) -> Real16InvocationDomain8616 | None:
    """Prove one transported premise for a decoded edge into a callee head.

    The row's raw decoded target selects the transport shape: an exact
    head hit is a ``CALL_CHAINED`` edge over the callee surface; any
    other raw target the index normalized to this head is an
    ``ENCLOSED_ENTRY`` edge whose census runs over the enclosing surface
    rooted at the raw target. The parent premise is resolved recursively
    through the same session; ``None`` is returned whenever any leg
    cannot be proved — never a partial premise.
    """
    enclosing: object
    encoded: object
    parent: object
    parent_surface: object
    encoded = row.encoded_near_coordinates()
    if encoded is None or operator.eq(row.caller_start, callee_artifact.function_addr):
        return None
    raw_target = encoded[1]
    parent = _registered_invocation_premise_8616(
        project, row.caller_start, row.callsite_addr, source, resolution
    )
    if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
        import sys as _sys

        parent_status = (
            "none" if parent is None else
            f"{parent.kind.value} failure={None if parent.failure is None else parent.failure.value} "
            f"state={len(parent.callsite_call_state)}"
        )
        print(
            f"[idp-dbg] edge callee={callee_artifact.function_addr:#x} callsite={callsite_addr:#x} "
            f"caller={row.caller_start:#x} parent={parent_status}",
            file=_sys.stderr, flush=True,
        )
    if (
        parent is None
        or parent.failure is not None
        or not parent.callsite_call_state
    ):
        return None
    from .real16_invocation_domain import (
        Real16CallChainLink8616,
        Real16EnclosedEntryLink8616,
        _retained_parent_census_surface_8616,
        prove_fresh_real16_chained_invocation_domain_8616,
        prove_real16_enclosed_invocation_domain_8616,
    )

    parent_surface = _retained_parent_census_surface_8616(parent)
    if parent_surface is None:
        return None
    callsite_artifact, callsite_boundary = parent_surface
    if operator.eq(raw_target, callee_artifact.function_addr):
        link: Real16CallChainLink8616 | Real16EnclosedEntryLink8616
        link = Real16CallChainLink8616(
            parent=parent,
            callsite_index=source.callsite_index,
            callsite=row,
            callsite_artifact=callsite_artifact,
            callsite_boundary=callsite_boundary,
            call_state=parent.callsite_call_state,
            callee_artifact=callee_artifact,
            callee_boundary=callee_boundary,
        )
        return prove_fresh_real16_chained_invocation_domain_8616(
            project,
            callee_coverage,
            callsite_addr,
            boot=source.boot,
            boot_recompute=source.boot_recompute,
            chain=link,
            entry_call_preservations=callee_records,
            declared_services=source.declared_services,
        )
    else:
        enclosing = _enclosing_surface_8616(project, raw_target)
        if enclosing is None:
            return None
        enclosing_boundary, enclosing_artifact, enclosing_records = enclosing
        link = Real16EnclosedEntryLink8616(
            parent=parent,
            callsite_index=source.callsite_index,
            callsite=row,
            callsite_artifact=callsite_artifact,
            callsite_boundary=callsite_boundary,
            call_state=parent.callsite_call_state,
            enclosing_artifact=enclosing_artifact,
            enclosing_boundary=enclosing_boundary,
            callee_artifact=callee_artifact,
            callee_boundary=callee_boundary,
        )
        premise = prove_real16_enclosed_invocation_domain_8616(
            project,
            callee_coverage,
            callsite_addr,
            boot=source.boot,
            boot_recompute=source.boot_recompute,
            chain=link,
            entry_call_preservations=enclosing_records,
            declared_services=source.declared_services,
        )
    if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
        import sys as _sys

        print(
            f"[idp-dbg] chained callee={callee_artifact.function_addr:#x} callsite={callsite_addr:#x} "
            f"kind={premise.kind.value} failure={None if premise.failure is None else premise.failure.value} "
            f"site={premise.refusal_site}",
            file=_sys.stderr, flush=True,
        )
    if premise.failure is None and premise.complete:
        return premise
    return None


def _publish_missing_caller_8616(
    project: object, head_addr: int, boundary: ExactFunctionRangeBoundary8616,
) -> IRFunctionArtifact | None:
    """Publish only an exact, refusal-free native body for a missing caller."""
    from .vex_import import build_x86_16_ir_function_artifact


    artifact = build_x86_16_ir_function_artifact(project, boundary)
    if artifact is None:
        _idp_none_8616(head_addr, "import", "no artifact")
        return None
    if type(artifact) is not IRFunctionArtifact:
        _idp_none_8616(head_addr, "import", type(artifact).__name__)
        return None
    if (
        operator.ne(artifact.function_addr, head_addr)
        or artifact.refusals
        or any(block.refusals for block in iter(artifact.blocks))
    ):
        _idp_none_8616(head_addr, "import-refusals", (
            type(artifact).__name__,
            tuple(str(refusal.kind) for refusal in artifact.refusals[:4]),
            tuple(
                (hex(block.addr), tuple(str(refusal.kind) for refusal in block.refusals[:3]))
                for block in iter(artifact.blocks) if block.refusals
            )[:4],
        ))
        return None
    publication = publish_function_ir_artifact_8616(project, artifact)
    if publication.verdict is not FunctionIRArtifactVerdict8616.PROVEN or publication.artifact is not artifact:
        _idp_none_8616(head_addr, "publish", str(publication.verdict))
        return None
    return artifact


def _caller_premise_surface_8616(
    project: object, head_addr: cython.longlong,
) -> tuple[IRFunctionArtifact, ExactFunctionRangeBoundary8616, IRBoundaryCoverageResult8616] | None:
    """Resolve one native caller surface without publishing conditional evidence.

    The caller's premise session must guard this demand before import. Only a
    missing registration permits ordinary native intake; conflicting registry
    entries never trigger a replacement. Refusal-free native intake establishes
    registry ownership; byte-bound coverage must then close before premise use.
    """
    artifact: object
    boundary: object
    registered = registered_function_ir_artifact_8616(project, head_addr)
    if registered.verdict is FunctionIRArtifactVerdict8616.PROVEN and registered.artifact is not None:
        artifact = registered.artifact
    elif registered.failure is FunctionIRArtifactFailure8616.NOT_REGISTERED:
        artifact = None
    else:
        _idp_none_8616(head_addr, "registered", (str(registered.verdict), str(registered.failure)))
        return None
    boundary = _exact_boundary_for_8616(project, head_addr)
    if (
        boundary is None or operator.ne(boundary.addr, head_addr)
        or boundary.project is not project
    ):
        _idp_none_8616(head_addr, "boundary", None if boundary is None else "foreign-or-misaligned")
        return None
    if artifact is None:
        artifact = _publish_missing_caller_8616(project, head_addr, boundary)
        if artifact is None:
            return None
    coverage = prove_ir_boundary_coverage_8616(project, boundary, artifact)
    if coverage.failure is not None:
        # The producer sealed this exact typed failure from one live
        # observation in the expression above, with no intervening call a
        # mutation could hide behind; ``complete`` would repeat that
        # identical observation synchronously. Retained/public consumers
        # still replay the full check through ``complete``/``complete_for``.
        _idp_none_8616(head_addr, "coverage", str(coverage.failure))
        return None
    return artifact, boundary, coverage


def _idp_none_8616(head_addr: cython.longlong, stage: str, detail: object) -> None:
    """Trace why one caller-surface demand returned no evidence (``INERTIA_DEBUG_TIMING``)."""
    if not (__debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING")):
        return
    import sys

    print(
        f"[idp-dbg] surface-none head={head_addr:#x} stage={stage} detail={detail}",
        file=sys.stderr, flush=True,
    )


@cython.ccall
def _retry_registered_parent_edges_8616(
    project: object,
    rows: object,
    callsite_addr: cython.longlong,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    coverage: IRBoundaryCoverageResult8616,
    records: object,
    source: Real16InvocationSource8616,
    resolution: _PremiseResolution8616,
) -> Real16InvocationDomain8616 | None:
    """Try authenticated parent edges until one closes before expiry."""
    premise: object
    row: object
    for row in rows:
        if _resolution_deadline_expired_8616(project, resolution.deadline):
            return None
        premise = _edge_invocation_premise_8616(
            project,
            source,
            row,
            callsite_addr,
            artifact,
            boundary,
            coverage,
            records,
            resolution,
        )
        if _resolution_deadline_expired_8616(project, resolution.deadline):
            return None
        if premise is not None:
            return premise
    return None


def _all_parent_prefixes_blocked_8616(
    project: object, source: Real16InvocationSource8616, resolution: _PremiseResolution8616,
    rows: tuple[DecodedDirectCallsite8616, ...],
) -> bool:
    """Avoid collecting a child prefix when every parent must refuse.

    Only a retained, still-current missing service at an unavoidable boot
    interrupt is decisive. No child verdict survives this lookup. Alternate
    admissions, a changed mapping or even one unknown parent require replay.
    """
    if not rows or source.function_entries:
        return False
    if resolution.remaining < len(rows) or len(resolution.in_flight) >= _ENTRY_PREMISE_MAX_DEPTH_8616:
        return False
    for row in rows:
        if row.caller_start in resolution.in_flight or row.encoded_near_coordinates() is None:
            return False
        blocked = resolution.blocked_prefixes.get((row.caller_start, row.callsite_addr))
        if blocked is None:
            candidate = native_boot_blocker_8616()
            if not isinstance(candidate, RawBootBlockedPrefix8616):
                return False
            blocked = candidate
        if not raw_boot_blocked_prefix_matches_8616(
            blocked, project, source, row.caller_start, row.callsite_addr,
        ):
            return False
    # Preserve the term charge of each registered parent request even
    # when its already authenticated refusal avoids the prefix work.
    resolution.remaining -= len(rows)
    resolution.blocked_prefix_reuse_count += len(rows)
    return True


@cython.ccall
def _retry_registered_invocation_premise_8616(
    project: object,
    head_addr: cython.longlong,
    callsite_addr: cython.longlong,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    coverage: IRBoundaryCoverageResult8616,
    source: Real16InvocationSource8616,
    resolution: _PremiseResolution8616,
    *,
    retry_boot: cython.bint,
) -> Real16InvocationDomain8616 | None:
    """Retry one refused caller premise only through available evidence."""
    retried: object
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    rows = source.callsite_index.for_target(head_addr)
    if not retry_boot and (not rows or _all_parent_prefixes_blocked_8616(project, source, resolution, rows)):
        return None
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    # The caller census stops at this CALL. Collect only the CFG prefix;
    # its own independent replay refuses if a necessary record is absent.
    records = _prefix_records_8616(project, artifact, boundary, callsite_addr, resolution)
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    if retry_boot:
        retried = _boot_retry_invocation_premise_8616(
            project, coverage, callsite_addr, source, records
        )
        if _resolution_deadline_expired_8616(project, resolution.deadline):
            return None
        if retried is not None:
            return retried
    return _retry_registered_parent_edges_8616(
        project,
        rows,
        callsite_addr,
        artifact,
        boundary,
        coverage,
        records,
        source,
        resolution,
    )


def _idp_raw_boot_debug_8616(
    head_addr: cython.longlong, callsite_addr: cython.longlong,
    premise: Real16InvocationDomain8616,
) -> None:
    """Trace one raw-boot premise outcome under ``INERTIA_DEBUG_TIMING`` (diagnostic only)."""
    if not (__debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING")):
        return
    import sys

    print(
        f"[idp-dbg] raw-boot head={head_addr:#x} callsite={callsite_addr:#x} "
        f"kind={premise.kind.value} failure={None if premise.failure is None else premise.failure.value} "
        f"site={premise.refusal_site}",
        file=sys.stderr, flush=True,
    )


def _raw_boot_invocation_premise_8616(
    project: object,
    head_addr: cython.longlong,
    callsite_addr: cython.longlong,
    source: Real16InvocationSource8616,
    resolution: _PremiseResolution8616 | None = None,
    *,
    allow_call_records: cython.bint = True,
) -> Real16InvocationDomain8616 | None:
    """Attempt source-bound startup census before recursive universal intake.

    A genuine source-bound MZ boot may reach its pending-edge callsite
    before any registered coverage exists. The raw surface is censused in
    place and retained only on the returned premise — it is never
    published to the universal registry. ``None`` means no raw census was
    available; an attempted census retains its typed result, including a
    refusal, so the resolver can distinguish missing evidence from a
    service contract that ordinary intake cannot supply. Expiry is a non-result:
    never start a native import, freshness snapshot or replay after the deadline.
    A managed request may retry a call-boundary refusal with independently
    proved effects of calls on the same census prefix; standalone record-free
    probes retain their cheap ordinary-call barrier admission.
    ``allow_call_records=False`` permits only an independent record-free
    census, including when a later obligation for this boot head is in flight.
    """
    artifact: object
    boundary: object
    deadline = None if resolution is None else resolution.deadline
    if _resolution_deadline_expired_8616(project, deadline):
        return None
    from .real16_invocation_domain import (
        Real16InvocationFailure8616,
        _invocation_boot_evidence_8616,
        real16_native_census_import_8616,
    )

    evidence = _invocation_boot_evidence_8616(source.boot)
    if (
        _resolution_deadline_expired_8616(project, deadline)
        or isinstance(evidence, Real16InvocationFailure8616)
        or operator.ne(evidence.entry_linear, head_addr)
    ):
        _idp_none_8616(head_addr, "boot-evidence", (
            type(evidence).__name__,
            None if isinstance(evidence, Real16InvocationFailure8616) else hex(evidence.entry_linear),
        ))
        return None
    if (
        registered_function_ir_artifact_8616(project, head_addr).verdict
        is FunctionIRArtifactVerdict8616.PROVEN
    ):
        # A proven registered head keeps its ordinary coverage route; the
        # raw bootstrap exists only to reach genuine pending-selector
        # surfaces that cannot publish.
        _idp_none_8616(head_addr, "boot-registered-proven", None)
        return None
    if _resolution_deadline_expired_8616(project, deadline):
        return None
    boundary = _exact_boundary_for_8616(project, head_addr)
    if (
        boundary is None or boundary.project is not project or operator.ne(boundary.addr, head_addr)
        or _resolution_deadline_expired_8616(project, deadline)
    ):
        _idp_none_8616(head_addr, "boot-boundary", None if boundary is None else "foreign-or-misaligned")
        return None
    from .raw_boot_route_admission import RawBootRouteAdmission8616, raw_boot_route_admission_8616

    if (resolution is None or not allow_call_records) and raw_boot_route_admission_8616(project, boundary, callsite_addr) is RawBootRouteAdmission8616.ORDINARY_CALL_BARRIER:
        _idp_none_8616(head_addr, "boot-call-barrier", resolution is None)
        return None
    if _resolution_deadline_expired_8616(project, deadline):
        return None
    artifact = (
        real16_native_census_import_8616(project, boundary)
        if resolution is None else request_raw_boot_native_import_8616(
            resolution.native_imports, project, source, boundary, real16_native_census_import_8616,
            should_abort=lambda: _resolution_deadline_expired_8616(project, deadline),
        )
    )
    if artifact is None or _resolution_deadline_expired_8616(project, deadline):
        _idp_none_8616(head_addr, "boot-import", None if artifact is None else "deadline")
        return None
    return _prove_boot_surface_8616(
        project, artifact, boundary, head_addr, callsite_addr, source, resolution, allow_call_records,
    )


def _live_boot_parent_8616(
    resolution: _PremiseResolution8616, source: Real16InvocationSource8616,
    artifact: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616, site: int,
) -> Real16InvocationDomain8616 | None:
    """Require both the current native import and the traversal's live admission."""
    from .real16_boot_entry_link import RawBootEntrySurface8616
    from .real16_invocation_domain import _accepted_chain_parent_replay_8616

    key = (boundary.addr, site)
    retained = resolution.boot_parents.get(key)
    if retained is None:
        return None
    authority, parent = retained
    surface = parent.chain
    if (authority is source and type(surface) is RawBootEntrySurface8616
            and surface.artifact is artifact and surface.boundary is boundary
            and _accepted_chain_parent_replay_8616(parent) is not None):
        return parent
    del resolution.boot_parents[key]
    return None


def _prove_boot_surface_8616(
    project: object, artifact: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616,
    head_addr: int, callsite_addr: int, source: Real16InvocationSource8616,
    resolution: _PremiseResolution8616 | None, allow_call_records: bool,
) -> Real16InvocationDomain8616 | None:
    """Prepare a linear boot prefix only for managed requests that admit records."""
    from .real16_boot_entry_link import RawBootEntrySurface8616
    from .real16_invocation_domain import prove_real16_raw_boot_invocation_domain_8616

    deadline = None if resolution is None else resolution.deadline
    initial_records: tuple = ()
    if allow_call_records and resolution is not None:
        parent = _live_boot_parent_8616(resolution, source, artifact, boundary, callsite_addr)
        if parent is not None:
            return parent
        from .real16_boot_return import prepare_boot_prefix_8616

        with direct_evidence_deadline_scope_8616(project, resolution.deadline):
            initial_records = prepare_boot_prefix_8616(project, source, artifact, boundary, callsite_addr)
        if _resolution_deadline_expired_8616(project, deadline):
            return None
    premise = prove_real16_raw_boot_invocation_domain_8616(
        project, RawBootEntrySurface8616(artifact, boundary), callsite_addr,
        boot=source.boot, boot_recompute=source.boot_recompute,
        declared_services=source.declared_services, entry_call_preservations=initial_records,
        admit_fresh=resolution is not None,
    )
    if allow_call_records:
        premise = _retry_raw_boot_call_prefix_8616(
            project, artifact, boundary, callsite_addr, source, resolution, premise, initial_records,
        )
    if allow_call_records and resolution is not None and premise is not None and premise.failure is None:
        resolution.boot_parents[(head_addr, callsite_addr)] = (source, premise)
    _idp_raw_boot_debug_8616(head_addr, callsite_addr, premise)
    return None if _resolution_deadline_expired_8616(project, deadline) else premise


@cython.ccall
def _prefix_call_sites_8616(artifact: IRFunctionArtifact, callsite_addr: cython.longlong) -> frozenset[cython.longlong]:
    """Select prior CALL rows using the census's own CFG ancestry relation."""
    block: object
    instruction: object
    from .real16_invocation_domain import (
        Real16InvocationFailure8616,
        _callsite_block_8616,
        _dangerous_block_addrs_8616,
    )

    target = _callsite_block_8616(artifact, callsite_addr)
    if isinstance(target, Real16InvocationFailure8616):
        return frozenset()
    ancestors = _dangerous_block_addrs_8616(artifact, target)
    sites: set[cython.longlong] = set()
    for block in artifact.blocks:
        if block.addr not in ancestors:
            continue
        for instruction in block.instrs:
            if block is target and operator.eq(instruction.addr, callsite_addr):
                break
            if instruction.op == "CALL" and type(instruction.addr) is int:
                sites.add(instruction.addr)
    return frozenset(sites)


@cython.ccall
def _prefix_records_8616(
    project: object, artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616, callsite_addr: cython.longlong,
    resolution: _PremiseResolution8616,
    selected_sites: frozenset[int] | None = None,
    records: object = (),
    *, universal_only: bool = False,
) -> tuple[EntryDomainCallPreservation8616, ...]:
    """Collect exact prefix call records within the existing premise session.

    ``records`` is the pool already proved for earlier rows of the same
    caller surface: a selected later row is reached only across them, so its
    own record is collected with that pool beside the selected site.
    """
    previous: object
    sites = _prefix_call_sites_8616(artifact, callsite_addr) if selected_sites is None else selected_sites
    if not sites or _resolution_deadline_expired_8616(project, resolution.deadline):
        return ()
    previous = _active_premise_resolution_8616(project)
    if previous is not None and previous is not resolution:
        return ()
    holder = cast(_PremiseResolutionSurface8616, project)
    if previous is None:
        holder._inertia_entry_domain_premise_resolution_8616 = resolution
    try:
        collected = collect_entry_domain_call_preservations_8616(
            project, artifact, boundary,
            direct_target_resolver=cast(DirectCallTargetResolver8616, _premise_target_resolver_8616(project)),
            selected_callsites=frozenset(sites), entry_call_preservations=records, universal_only=universal_only,
        )
        return cast(tuple[EntryDomainCallPreservation8616, ...], collected)
    finally:
        if previous is None:
            holder._inertia_entry_domain_premise_resolution_8616 = None


def _raw_boot_retry_exhaustion_8616(
    premise: Real16InvocationDomain8616,
) -> Real16InvocationDomain8616 | None:
    """Keep the blocked caller site when its nested proof spends the shared allowance."""
    from .real16_invocation_domain import Real16InvocationFailure8616

    with segment_call_dependency_traversal_scope_8616() as traversal:
        if traversal.census_work_units > traversal.census_work_limit:
            return replace(premise, failure=Real16InvocationFailure8616.CENSUS_WORK_EXCEEDED)
        if deadline_reached_8616(traversal.effective_census_deadline_8616):
            return replace(premise, failure=Real16InvocationFailure8616.CENSUS_DEADLINE_EXCEEDED)
    return None


@cython.ccall
def _retry_raw_boot_call_prefix_8616(
    project: object, artifact: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616,
    callsite_addr: cython.longlong, source: Real16InvocationSource8616,
    resolution: _PremiseResolution8616 | None, premise: Real16InvocationDomain8616,
    initial_records: tuple[EntryDomainCallPreservation8616, ...] = (),
) -> Real16InvocationDomain8616:
    """Retry only a call-boundary refusal with independently proven prefix effects."""
    from .real16_boot_entry_link import RawBootEntrySurface8616
    from .real16_boot_return import boot_return_record_8616
    from .real16_invocation_domain import Real16InvocationFailure8616, prove_real16_raw_boot_invocation_domain_8616

    if (
        resolution is None
        or premise.failure is not Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
        or _resolution_deadline_expired_8616(project, resolution.deadline)
    ):
        return premise
    sites = _prefix_call_sites_8616(artifact, callsite_addr)
    attempted: set[int] = {record.callsite_addr for record in initial_records}
    records: tuple = initial_records
    while premise.failure is Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN:
        site = premise.refusal_site
        if site is None or site.function_addr != artifact.function_addr:
            break
        address = site.instruction_addr
        if address in attempted or address not in sites:
            break
        attempted.add(address)
        with direct_evidence_deadline_scope_8616(project, resolution.deadline):
            scoped = boot_return_record_8616(project, source, artifact, boundary, address, records)
        exhausted = _raw_boot_retry_exhaustion_8616(premise)
        if exhausted is not None:
            return exhausted
        if _resolution_deadline_expired_8616(project, resolution.deadline):
            break
        batch = (scoped,) if scoped is not None else _prefix_records_8616(
            project, artifact, boundary, callsite_addr, resolution, frozenset((address,)), records,
        )
        exhausted = _raw_boot_retry_exhaustion_8616(premise)
        if exhausted is not None:
            return exhausted
        if (len(batch) != 1 or batch[0].failure is not None
                or _resolution_deadline_expired_8616(project, resolution.deadline)):
            break
        records = (*records, batch[0])
        premise = prove_real16_raw_boot_invocation_domain_8616(
            project, RawBootEntrySurface8616(artifact, boundary), callsite_addr,
            boot=source.boot, boot_recompute=source.boot_recompute,
            entry_call_preservations=records, declared_services=source.declared_services,
            admit_fresh=resolution is not None,
        )
    return premise


class _RawBootPremiseStatus8616(StrEnum):
    """Resolution action for one optional source-bound raw boot census."""

    PROVEN = "proven"
    REFUSED = "refused"
    RETRY = "retry"


@cython.ccall
def _retain_blocked_boot_premise_8616(
    project: object, head_addr: cython.longlong, callsite_addr: cython.longlong,
    source: Real16InvocationSource8616, resolution: _PremiseResolution8616,
    premise: Real16InvocationDomain8616 | None,
) -> cython.bint:
    """Store only a current native missing prerequisite in this bounded request."""
    retained: object
    key = (head_addr, callsite_addr)
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        resolution.blocked_prefixes.pop(key, None)
        return False
    retained = retain_raw_boot_blocked_prefix_8616(project, source, head_addr, callsite_addr, premise)
    if retained is None or _resolution_deadline_expired_8616(project, resolution.deadline):
        resolution.blocked_prefixes.pop(key, None)
        return False
    resolution.blocked_prefixes[key] = retained
    pin_native_boot_blocker_8616(retained)
    return True


@cython.ccall
def _request_raw_boot_premise_8616(
    project: object, head_addr: cython.longlong, callsite_addr: cython.longlong,
    source: Real16InvocationSource8616, resolution: _PremiseResolution8616,
) -> Real16InvocationDomain8616 | None:
    """Reuse only unchanged impossible prerequisites within this bounded request."""
    blocked: object
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    key = (head_addr, callsite_addr)
    blocked = resolution.blocked_prefixes.get(key)
    if blocked is not None and raw_boot_blocked_prefix_matches_8616(
        blocked, project, source, head_addr, callsite_addr,
    ):
        if _resolution_deadline_expired_8616(project, resolution.deadline):
            resolution.blocked_prefixes.pop(key, None)
            return None
        resolution.blocked_prefix_reuse_count += 1
        retained_premise: Real16InvocationDomain8616 | None = blocked.premise
        return retained_premise
    premise = _raw_boot_invocation_premise_8616(project, head_addr, callsite_addr, source, resolution)
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    _retain_blocked_boot_premise_8616(project, head_addr, callsite_addr, source, resolution, premise)
    return premise


@cython.ccall
def _raw_boot_census_retry_expired_8616(premise: Real16InvocationDomain8616) -> cython.bint:
    """Check an already exhausted census budget without renewing its deadline.

    An old refusal cannot exhaust a fresh request. Only a current request
    or nested-operation deadline can rule out further census proofs.
    Entering an absent traversal leaves its deadline unset and permits retry.
    """
    from .real16_invocation_domain import Real16InvocationFailure8616
    from .segment_call_preservation import segment_call_dependency_traversal_scope_8616

    if premise.failure is not Real16InvocationFailure8616.CENSUS_DEADLINE_EXCEEDED:
        return False
    with segment_call_dependency_traversal_scope_8616() as traversal:
        return bool(deadline_reached_8616(traversal.effective_census_deadline_8616))


@cython.ccall
def _raw_boot_premise_status_8616(
    project: object,
    premise: object,
    source: Real16InvocationSource8616,
    head_addr: cython.longlong,
    deadline: float | None,
) -> _RawBootPremiseStatus8616:
    """Replay raw evidence and retain only useful registered-intake retries.

    Native re-import cannot supply a missing declared environment or prove
    an unknown selector. Incoming parent edges may carry different state
    and therefore retain ordinary registered-coverage recovery. The caller
    must check its request deadline after this potentially expensive replay.
    """
    from .real16_invocation_domain import Real16InvocationFailure8616

    if _resolution_deadline_expired_8616(project, deadline):
        return _RawBootPremiseStatus8616.REFUSED
    if premise is None:
        return _RawBootPremiseStatus8616.RETRY
    if _raw_boot_census_retry_expired_8616(premise):
        return _RawBootPremiseStatus8616.REFUSED
    if premise.complete:
        return _RawBootPremiseStatus8616.PROVEN
    if (
        premise.failure is Real16InvocationFailure8616.DECLARED_SERVICE_UNPROVEN
        and not source.callsite_index.for_target(head_addr)
    ):
        return _RawBootPremiseStatus8616.REFUSED
    return _RawBootPremiseStatus8616.RETRY


def _unique_blocked_route_8616(
    project: object, source: Real16InvocationSource8616, resolution: _PremiseResolution8616,
    rows: tuple[DecodedDirectCallsite8616, ...], entry: cython.longlong,
) -> bool:
    """Walk unique indexed callers up to a live, blocked boot edge.

    An intermediate head with another route, an in-flight demand or a
    non-near call requires ordinary intake. Charge each skipped parent
    only after the final boot edge rebinds its source, index and bytes.
    """
    if source.function_entries or (not resolution.blocked_prefixes and native_boot_blocker_8616() is None):
        return False
    visited = set(resolution.in_flight)
    remaining = resolution.remaining
    while len(rows) == 1 and remaining > 0 and len(visited) < _ENTRY_PREMISE_MAX_DEPTH_8616:
        row = rows[0]
        parent = row.caller_start
        if parent in visited or row.encoded_near_coordinates() is None:
            return False
        if operator.eq(parent, entry):
            if not _all_parent_prefixes_blocked_8616(project, source, resolution, rows):
                return False
            resolution.remaining = remaining - 1
            return True
        visited.add(parent)
        remaining -= 1
        rows = source.callsite_index.for_target(parent)
    return False


@cython.ccall
def _current_entry_route_status_8616(
    project: object, source: Real16InvocationSource8616, head_addr: cython.longlong,
    resolution: _PremiseResolution8616, status: _RawBootPremiseStatus8616,
) -> _RawBootPremiseStatus8616:
    """Stop retry intake only when both current entry routes cannot apply.

    Recheck every retained parent blocker before skipping the child census.
    Unknown boot evidence retains intake. This is not global unreachability or
    index completeness: native intake retains separate records and cannot
    extend this source index. Extraction consumes the shared request budget.
    """
    from .real16_invocation_domain import (
        Real16InvocationFailure8616,
        _invocation_boot_evidence_8616,
    )

    if status is not _RawBootPremiseStatus8616.RETRY or _resolution_deadline_expired_8616(project, resolution.deadline):
        return status
    evidence = _invocation_boot_evidence_8616(source.boot)
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return _RawBootPremiseStatus8616.REFUSED
    if isinstance(evidence, Real16InvocationFailure8616) or operator.eq(evidence.entry_linear, head_addr):
        return status
    rows = source.callsite_index.for_target(head_addr)
    if len(rows) == 1:
        blocked = _unique_blocked_route_8616(project, source, resolution, rows, evidence.entry_linear)
    else:
        blocked = _all_parent_prefixes_blocked_8616(project, source, resolution, rows)
    if not rows or blocked:
        return _RawBootPremiseStatus8616.REFUSED
    return status


@cython.ccall
def _independent_reentrant_boot_premise_8616(
    project: object, head_addr: cython.longlong, callsite_addr: cython.longlong,
    source: Real16InvocationSource8616, resolution: _PremiseResolution8616,
) -> Real16InvocationDomain8616 | None:
    """Prove an earlier boot prefix without consuming recursive call records.

    The raw owner authenticates the genuine boot head and never publishes
    universal coverage. Disabling record collection prevents an in-flight
    obligation from being used as its own premise. A prior unproven CALL still
    refuses, and the existing request deadline bounds replay and consumption.
    """
    premise: object
    if (
        resolution.remaining <= 0
        or len(resolution.in_flight) >= _ENTRY_PREMISE_MAX_DEPTH_8616
        or _resolution_deadline_expired_8616(project, resolution.deadline)
    ):
        return None
    resolution.remaining -= 1
    premise = _raw_boot_invocation_premise_8616(
        project, head_addr, callsite_addr, source, resolution, allow_call_records=False,
    )
    if premise is None or not premise.complete:
        return None
    return None if _resolution_deadline_expired_8616(project, resolution.deadline) else premise


def _function_entry_for_head_8616(
    source: Real16InvocationSource8616, head_addr: cython.longlong,
) -> DeclaredFunctionEntryAdmission8616 | None:
    """Select an explicit entry by exact coordinate, never by a library name."""
    if not _function_entries_valid_8616(source):
        raise TypeError("invocation source requires unambiguous typed function entries")
    return next((entry for entry in iter(source.function_entries)
                 if operator.eq((entry.spec.entry_segment << 4) + entry.spec.entry_offset, head_addr)), None)


@cython.ccall
def _declared_function_premise_8616(
    project: object,
    source: Real16InvocationSource8616,
    admission: DeclaredFunctionEntryAdmission8616,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    callsite_addr: cython.longlong,
    records: object = (),
    *, deadline: float | None = None,
) -> Real16InvocationDomain8616 | None:
    """Replay the declared entry over an exact native surface with no boot walk."""
    from .real16_invocation_domain import (
        DeclaredFunctionEntryLink8616,
        prove_fresh_real16_declared_function_entry_domain_8616,
    )

    if _resolution_deadline_expired_8616(project, deadline):
        return None
    premise = prove_fresh_real16_declared_function_entry_domain_8616(
        project, DeclaredFunctionEntryLink8616(admission, artifact, boundary),
        callsite_addr, boot=source.boot, boot_recompute=source.boot_recompute,
        entry_call_preservations=records, declared_services=source.declared_services,
    )
    if _resolution_deadline_expired_8616(project, deadline):
        return None
    return premise


@cython.ccall
def _import_declared_function_premise_8616(
    project: object,
    source: Real16InvocationSource8616,
    admission: DeclaredFunctionEntryAdmission8616,
    callsite_addr: cython.longlong,
    resolution: _PremiseResolution8616 | None = None,
) -> Real16InvocationDomain8616 | None:
    """Import only the declared extent without publishing conditional code.

    A request-managed premise whose record-free census refuses at an interior
    call row of the declared function retries once with the independently
    proved effects of that row's call.
    """
    artifact: object
    boundary: object
    from .declared_entry_boundary import declared_entry_boundary_8616
    from .real16_invocation_domain import DeclaredFunctionEntryLink8616, real16_native_census_import_8616

    start, end = admission.spec.range_start, admission.spec.range_end
    if type(start) is not int or type(end) is not int or not 0 <= start < end <= 0x100000:
        return None
    resolved = declared_entry_boundary_8616(
        project, admission, boot=source.boot, boot_recompute=source.boot_recompute,
    )
    if resolved is None:
        return None
    boundary = resolved.boundary
    artifact = real16_native_census_import_8616(project, boundary)
    if artifact is None:
        return None
    premise = _declared_function_premise_8616(
        project, source, admission, artifact, boundary, callsite_addr,
    )
    if (
        premise is None and resolution is not None
        and not _resolution_deadline_expired_8616(project, resolution.deadline)
    ):
        premise = _retry_declared_call_prefix_8616(
            project, source, DeclaredFunctionEntryLink8616(admission, artifact, boundary),
            callsite_addr, resolution,
        )
    if resolution is not None and _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    return premise


@cython.ccall
def _refused_caller_stop_8616(
    project: object, link: DeclaredFunctionEntryLink8616, callsite_addr: cython.longlong,
    records: tuple, source: Real16InvocationSource8616,
) -> tuple[object, object]:
    """Name the refusal a caller stop inherits, deriving the caller only when no row refusal is enrolled.

    A replay that refused at one of its own CALL rows enrolled that row for
    the identical root and record pool. That enrolled refusal is returned
    with its site and no derivation. A stop with no enrolled row — a
    resource bound, a service refusal, a row outside the artifact — is
    derived once more to learn its typed cause, exactly as before.
    """
    from .real16_invocation_domain import (
        Real16InvocationRefusalSite8616,
        _inherited_root_row_refusal_8616,
        prove_real16_declared_function_entry_domain_8616,
    )

    inherited = _inherited_root_row_refusal_8616(
        project, link, callsite_addr, source.boot, source.boot_recompute, None, records,
        tuple(source.declared_services),
    )
    if inherited is not None:
        return inherited.failure, Real16InvocationRefusalSite8616(
            function_addr=link.artifact.function_addr,
            block_addr=inherited.block.addr,
            instruction_addr=inherited.instruction.addr,
        )
    domain = prove_real16_declared_function_entry_domain_8616(
        project, link, callsite_addr, boot=source.boot, boot_recompute=source.boot_recompute,
        entry_call_preservations=records, declared_services=source.declared_services,
    )
    return domain.failure, domain.refusal_site


@cython.ccall
def _retry_declared_call_prefix_8616(
    project: object, source: Real16InvocationSource8616, link: DeclaredFunctionEntryLink8616,
    callsite_addr: cython.longlong, resolution: _PremiseResolution8616,
) -> Real16InvocationDomain8616 | None:
    """Retry only a call-boundary refusal with independently proved prefix effects.

    An explicit entry's counterpart of the raw-boot prefix retry: each
    interior CALL row where the declared census refused is bound to its own
    record, collected beside the records already proved for earlier rows of
    the same surface, and the identical declared census is replayed with
    them. The retried premise keeps the explicit entry's own conditional
    domain — a refused declaration never becomes a different boot-rooted
    proof. A stop that still refuses returns ``None``, exactly as the
    record-free route did; an expired request is likewise no premise.
    A replay that refused enrolled its row, so the next step reads that
    refusal instead of deriving the identical census a second time.
    """
    from .real16_invocation_domain import (
        Real16InvocationFailure8616,
        prove_fresh_real16_declared_function_entry_domain_8616,
    )

    artifact, boundary = link.artifact, link.boundary
    failure, site = _refused_caller_stop_8616(project, link, callsite_addr, (), source)
    if failure is not Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN:
        return None
    sites = _prefix_call_sites_8616(artifact, callsite_addr)
    attempted: set[int] = set()
    records: tuple = ()
    while failure is Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN:
        if site is None or site.function_addr != artifact.function_addr:
            break
        address = site.instruction_addr
        if address in attempted or address not in sites:
            break
        attempted.add(address)
        batch = _prefix_records_8616(
            project, artifact, boundary, callsite_addr, resolution, frozenset((address,)), records,
        )
        if (len(batch) != 1 or batch[0].failure is not None
                or _resolution_deadline_expired_8616(project, resolution.deadline)):
            break
        records = (*records, batch[0])
        if _resolution_deadline_expired_8616(project, resolution.deadline):
            return None
        fresh = prove_fresh_real16_declared_function_entry_domain_8616(
            project, link, callsite_addr, boot=source.boot, boot_recompute=source.boot_recompute,
            entry_call_preservations=records, declared_services=source.declared_services,
        )
        if fresh is not None:
            return fresh
        failure, site = _refused_caller_stop_8616(project, link, callsite_addr, records, source)
    return None


@cython.ccall
def _resolve_registered_surface_8616(
    project: object,
    head_addr: cython.longlong,
    callsite_addr: cython.longlong,
    source: Real16InvocationSource8616,
    resolution: _PremiseResolution8616,
    admission: object,
) -> Real16InvocationDomain8616 | None:
    """Choose explicit entry or boot provenance inside the shared demand guard."""
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    if admission is not None:
        # An explicit entry selects its own conditional domain. A refused
        # declaration cannot silently become a different boot-rooted proof.
        declared = _import_declared_function_premise_8616(
            project, source, admission, callsite_addr, resolution,
        )
        if _resolution_deadline_expired_8616(project, resolution.deadline):
            return None
        return declared
    boot_premise = _request_raw_boot_premise_8616(project, head_addr, callsite_addr, source, resolution)
    boot_status = _raw_boot_premise_status_8616(
        project, boot_premise, source, head_addr, resolution.deadline,
    )
    boot_status = _current_entry_route_status_8616(
        project, source, head_addr, resolution, boot_status,
    )
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        # Raw intake and completeness replay ran native work; an expired session
        # must not admit its late result or fall into universal intake.
        return None
    if boot_status is _RawBootPremiseStatus8616.PROVEN:
        return boot_premise
    if boot_status is _RawBootPremiseStatus8616.REFUSED:
        return None
    if boot_premise is None:
        scoped = _unpublished_call_prefix_8616(project, head_addr, callsite_addr, source, resolution)
        if _resolution_deadline_expired_8616(project, resolution.deadline):
            return None
        if scoped is not None:
            return scoped
    return _registered_surface_premise_8616(project, head_addr, callsite_addr, source, resolution)


def _unpublished_call_prefix_8616(
    project: object, head_addr: int, callsite_addr: int,
    source: Real16InvocationSource8616, resolution: _PremiseResolution8616,
) -> Real16InvocationDomain8616 | None:
    """Try a scoped nested CALL before publishing a missing multi-call body.

    Publication collects every sibling and can spend the traversal budget
    proving calls outside the requested prefix. Keep the entire native CFG
    for the chained census. Only its prior CALL records are requested here.
    """
    from .native_import_surface_cache import native_import_request_8616
    from .real16_invocation_domain import real16_native_census_import_8616

    rows = source.callsite_index.for_target(head_addr)
    if len(rows) != 1 or rows[0].caller_start == head_addr:
        return None
    registered = registered_function_ir_artifact_8616(project, head_addr)
    if registered.failure is not FunctionIRArtifactFailure8616.NOT_REGISTERED:
        return None
    boundary = _exact_boundary_for_8616(project, head_addr)
    if boundary is None or boundary.addr != head_addr or boundary.project is not project:
        return None
    with native_import_request_8616():
        artifact = real16_native_census_import_8616(project, boundary)
        if artifact is None or _resolution_deadline_expired_8616(project, resolution.deadline):
            return None
        calls = {row.addr for block in artifact.blocks for row in block.instrs if row.op == "CALL"}
        if callsite_addr not in calls or len(calls) < 2:
            return None
        # Recursive collection here would demand the same caller at every
        # preceding site. The chained census authenticates each live visit.
        records = _prefix_records_8616(project, artifact, boundary, callsite_addr, resolution, universal_only=True)
        if _resolution_deadline_expired_8616(project, resolution.deadline):
            return None
        return _edge_invocation_premise_8616(
            project, source, rows[0], callsite_addr, artifact, boundary, None, records, resolution,
        )


@cython.ccall
def _registered_surface_premise_8616(
    project: object, head_addr: cython.longlong, callsite_addr: cython.longlong,
    source: Real16InvocationSource8616, resolution: _PremiseResolution8616,
) -> Real16InvocationDomain8616 | None:
    """Resolve universal caller coverage, then retry only satisfiable premises.

    A native-bound absent boot service is a missing prerequisite, not a
    successful invocation. Its request-local reuse cannot authorize a CALL.
    """
    surface: object
    from .real16_invocation_domain import (
        Real16InvocationFailure8616,
        prove_real16_invocation_domain_8616,
    )

    surface = _caller_premise_surface_8616(project, head_addr)
    if surface is None or _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    artifact, boundary, coverage = surface
    premise = prove_real16_invocation_domain_8616(
        project,
        coverage,
        callsite_addr,
        boot=source.boot,
        boot_recompute=source.boot_recompute,
        declared_services=source.declared_services,
    )
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
        import sys as _sys

        print(
            f"[idp-dbg] registered head={head_addr:#x} callsite={callsite_addr:#x} "
            f"kind={premise.kind.value} failure={None if premise.failure is None else premise.failure.value} "
            f"site={premise.refusal_site}",
            file=_sys.stderr, flush=True,
        )
    if premise.failure is None and premise.complete:
        return premise
    if _retain_blocked_boot_premise_8616(project, head_addr, callsite_addr, source, resolution, premise):
        return None
    return _retry_registered_invocation_premise_8616(
        project,
        head_addr,
        callsite_addr,
        artifact,
        boundary,
        coverage,
        source,
        resolution,
        retry_boot=(
            premise.failure
            is Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
        ),
    )


@cython.ccall
def _registered_invocation_premise_8616(
    project: object,
    head_addr: cython.longlong,
    callsite_addr: cython.longlong,
    source: Real16InvocationSource8616,
    resolution: _PremiseResolution8616,
) -> Real16InvocationDomain8616 | None:
    """Resolve a premise for one registered or source-bound native caller.

    Missing callers are imported only inside the existing bounded in-flight
    guard; refused or conditional bodies never enter the universal registry.
    A registered caller can be reached three ways, all proven: the
    source-authenticated MZ entry equals the head (``BOOT_ENTRY_PATH``),
    a decoded row lands on the head itself (``CALL_CHAINED``), or a
    decoded row lands on an enclosing entry whose boundary provably
    contains the head (``ENCLOSED_ENTRY``). Parents are resolved through
    the same bounded session so cyclic or over-deep caller graphs refuse
    deterministically instead of recursing without bound.
    """
    admission: object
    admission = _function_entry_for_head_8616(source, head_addr)
    if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
        import sys as _sys

        print(
            f"[idp-dbg] request head={head_addr:#x} callsite={callsite_addr:#x} "
            f"declared={admission is not None} flight={len(resolution.in_flight)} "
            f"remaining={resolution.remaining} expired={_resolution_deadline_expired_8616(project, resolution.deadline)}",
            file=_sys.stderr, flush=True,
        )
    if head_addr in resolution.in_flight:
        if admission is not None:
            return None
        return _independent_reentrant_boot_premise_8616(
            project, head_addr, callsite_addr, source, resolution,
        )
    if (
        len(resolution.in_flight) >= _ENTRY_PREMISE_MAX_DEPTH_8616
        or resolution.remaining <= 0
        or _resolution_deadline_expired_8616(project, resolution.deadline)
    ):
        return None
    resolution.remaining -= 1
    prior_in_flight = resolution.in_flight
    resolution.in_flight = prior_in_flight | {head_addr}
    try:
        return _resolve_registered_surface_8616(
            project, head_addr, callsite_addr, source, resolution, admission,
        )
    finally:
        resolution.in_flight = prior_in_flight


@cython.ccall
def _boot_retry_invocation_premise_8616(
    project: object,
    coverage: IRBoundaryCoverageResult8616,
    callsite_addr: cython.longlong,
    source: Real16InvocationSource8616,
    records: tuple[EntryDomainCallPreservation8616, ...],
) -> Real16InvocationDomain8616 | None:
    """Retry a boot-rooted proof with its surface's collected records.

    Invoked only after the unchanged boot proof refused at an interior
    call boundary: the censused entry prefix itself contains interior
    near calls whose bound evidence is the only sound way across. The
    retried proof consumes the in-flight records through the same exact
    artifact/block/instruction identity match as chained derivations —
    no authority is derived from the failed attempt or from any
    in-flight proof of the same obligation.
    """
    # Replaying only refusals cannot provide a call effect. Keep a mixed
    # pool intact so the census can authenticate each consumed record.
    for record in records:
        if record.failure is None:
            break
    else:
        return None
    from .real16_invocation_domain import (
        prove_real16_invocation_domain_8616,
    )

    retried = prove_real16_invocation_domain_8616(
        project,
        coverage,
        callsite_addr,
        boot=source.boot,
        boot_recompute=source.boot_recompute,
        entry_call_preservations=records,
        declared_services=source.declared_services,
    )
    if retried.failure is None and retried.complete:
        return retried
    return None


def _entering_rows_8616(
    source: Real16InvocationSource8616, function_addr: cython.longlong,
) -> tuple[DecodedDirectCallsite8616, ...]:
    """Return the decoded rows that enter ``function_addr``, in a fixed order.

    A callee is entered where its callers' bytes land, so the rows are read
    by encoded destination as well as by label: the label's rows come first
    in callsite order, then the rows whose bytes encode the address while the
    index stores them under a padding-skipped label. A row reached both ways
    is offered once.
    """
    labelled = source.callsite_index.for_target(function_addr)
    return labelled + tuple(
        row for row in builtins.iter(source.callsite_index.for_encoded_target(function_addr))
        if all(row is not kept for kept in builtins.iter(labelled))
    )


@cython.ccall
def _caller_invocation_premise_8616(
    project: object,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    callsite_addr: cython.longlong,
    entry_call_preservations: object,
) -> Real16InvocationDomain8616 | None:
    """Build a transported caller-domain premise for one exact callsite.

    For every decoded near-call edge that enters ``artifact``'s head — by
    label or by the address its bytes encode — retained in the project's
    source-authenticated index, the parent caller's own premise is resolved
    recursively — boot, chained, or enclosed — so its census proves the path
    to the edge callsite and captures the call-row state. A row landing on
    the head transports into the callee surface (``CALL_CHAINED``); a row
    landing on an enclosing entry transports into the enclosing surface that
    provably contains the whole callee (``ENCLOSED_ENTRY``). ``None`` is
    returned whenever no row proves — never a partial premise.
    """
    admission: object
    premise: object
    resolution: object
    source: object
    rows: object
    source = _invocation_premise_source_8616(project)
    if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
        import sys as _sys

        print(
            f"[idp-dbg] caller-demand fn={artifact.function_addr:#x} callsite={callsite_addr:#x} "
            f"source={source is not None} "
            f"rows={0 if source is None else len(_entering_rows_8616(source, artifact.function_addr))}",
            file=_sys.stderr, flush=True,
        )
    if source is None:
        return None
    surface = cast(_PremiseResolutionSurface8616, project)
    resolution = _active_premise_resolution_8616(project)
    root = resolution is None
    if resolution is None:
        resolution = _PremiseResolution8616(
            deadline=_active_direct_evidence_deadline_8616(project),
        )
        surface._inertia_entry_domain_premise_resolution_8616 = resolution
    prior_in_flight = resolution.in_flight
    resolution.in_flight = prior_in_flight | {artifact.function_addr}
    try:
        admission = _function_entry_for_head_8616(source, artifact.function_addr)
        if admission is not None:
            return _declared_function_premise_8616(
                project, source, admission, artifact, boundary, callsite_addr,
                entry_call_preservations, deadline=resolution.deadline,
            )
        rows = _entering_rows_8616(source, artifact.function_addr)
        for row in builtins.iter(rows):
            if _resolution_deadline_expired_8616(project, resolution.deadline):
                return None
            premise = _edge_invocation_premise_8616(
                project,
                source,
                row,
                callsite_addr,
                artifact,
                boundary,
                None,
                entry_call_preservations,
                resolution,
            )
            if _resolution_deadline_expired_8616(project, resolution.deadline):
                return None
            if premise is not None:
                return premise
        return None
    finally:
        resolution.in_flight = prior_in_flight
        if root:
            surface._inertia_entry_domain_premise_resolution_8616 = None


@cython.ccall
def entry_domain_invocation_premise_8616(
    project: object,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    callsite_addr: cython.longlong,
    entry_call_preservations: object = (),
) -> Real16InvocationDomain8616 | None:
    """Resolve a complete caller-domain premise for one exact row.

    Shared premise entry point for every entry-domain consumer: the direct
    near-call target binding retries with it on a bare selector-window
    refusal, and the terminal-jump proof consults it as its
    ``invocation_resolver`` when the joint fetch-window theorem cannot
    keep a decoded target invariant. The premise must be complete and
    bound to ``callsite_addr`` inside the identical ``artifact`` surface;
    anything weaker returns ``None`` so the caller's default refusal
    stands.
    """
    if (
        type(artifact) is not IRFunctionArtifact
        or type(boundary) is not ExactFunctionRangeBoundary8616
        or type(callsite_addr) is not int
    ):
        return None
    return _caller_invocation_premise_8616(
        project, artifact, boundary, callsite_addr, entry_call_preservations
    )


def _segment_state_preserved_registers_8616(
    state: SegmentStateArtifact, function_addr: object, return_block_addrs: object,
) -> tuple[str, ...]:
    """Project only identities proven at one entry and every given return exit.

    ``state`` is any segment state artifact; ``return_block_addrs`` are the
    blocks whose exits are the function's returns under that state.
    """
    # The state owner keeps its block maps untyped; each block's state maps a
    # segment register to its proven identity.
    entry_states = cast("typing.Any", state.entry_states)
    exit_states = cast("typing.Any", state.exit_states)
    entry = entry_states.get(function_addr, {})
    return tuple(
        register
        for register in iter(SEGMENT_REGISTERS)
        if register in entry
        and entry[register].origin is SegmentOrigin.PROVEN
        and entry[register].source is not None
        and all(
            register in exit_states.get(block_addr, {})
            and exit_states[block_addr][register].origin is SegmentOrigin.PROVEN
            and operator.eq(exit_states[block_addr][register].source, entry[register].source)
            for block_addr in iter(cast("typing.Any", return_block_addrs))
        )
    )


def _callee_preserved_registers_8616(
    callee: object,
) -> tuple[str, ...]:
    """Project only identities proven at callee entry and every return exit."""
    if callee is None:
        return ()
    return _segment_state_preserved_registers_8616(
        cast(SegmentStateArtifact, callee.state), callee.coverage.artifact.function_addr,
        callee.return_block_addrs,
    )


@dataclasses.dataclass(frozen=True, )
class _CallerInstructionPosition8616:
    """Operation-local identities and slots; these facts grant no proof."""

    artifact: IRFunctionArtifact
    block: IRBlock
    instruction: IRInstr
    blocks: object
    instructions: object
    block_index: cython.longlong
    instruction_index: cython.longlong

    def matches(self, artifact: IRFunctionArtifact, block: IRBlock, instruction: IRInstr) -> cython.bint:
        """Check current exact owners and slots without traversing their streams."""
        return (
            artifact is self.artifact and block is self.block and instruction is self.instruction
            and artifact.blocks is self.blocks and block.instrs is self.instructions
            and type(self.block_index) is int and type(self.instruction_index) is int
            and 0 <= self.block_index < len(self.blocks)
            and 0 <= self.instruction_index < len(self.instructions)
            and self.blocks[self.block_index] is block
            and self.instructions[self.instruction_index] is instruction
        )


def _capture_caller_instruction_position_8616(
    artifact: IRFunctionArtifact, block: IRBlock, instruction: IRInstr,
) -> _CallerInstructionPosition8616 | None:
    """Capture membership once before callbacks; malformed owners stay refused."""
    block_index: object
    instruction_index: object
    if type(artifact) is not IRFunctionArtifact or type(block) is not IRBlock:
        return None
    if type(instruction) is not IRInstr:
        return None
    block_index = next((index for index, row in builtins.iter(enumerate(artifact.blocks)) if row is block), None)
    instruction_index = next((index for index, row in builtins.iter(enumerate(block.instrs)) if row is instruction), None)
    if block_index is None or instruction_index is None:
        return None
    return _CallerInstructionPosition8616(
        artifact, block, instruction, artifact.blocks, block.instrs, block_index, instruction_index)


def _caller_surface_failure_8616(
    result: EntryDomainCallPreservation8616,
    *, position: _CallerInstructionPosition8616 | None = None,
) -> EntryDomainCallPreservationFailure8616 | None:
    """Rebind the caller side by exact object identity and coordinates.

    The in-flight caller cannot be registry-authenticated, so the proof must
    point back into the identical artifact surface: the retained block object
    must be a member of the retained artifact, the retained instruction must
    be a member of that block's stream, and the typed CALL coordinate must
    agree with the recorded callsite and the caller boundary root.
    """
    if type(result.artifact) is not IRFunctionArtifact:
        return EntryDomainCallPreservationFailure8616.CALLER_BINDING_MISMATCH
    if type(result.boundary) is not ExactFunctionRangeBoundary8616:
        return EntryDomainCallPreservationFailure8616.CALLER_BINDING_MISMATCH
    if operator.ne(result.boundary.addr, result.artifact.function_addr):
        return EntryDomainCallPreservationFailure8616.CALLER_BINDING_MISMATCH
    if position is None:
        # Standalone consumers keep their existing fresh scans and allocate
        # no temporary position object. Only the synchronous collector retains
        # a pre-callback position for its repeated reconciliation.
        member = (any(block is result.block for block in iter(result.artifact.blocks))
                  and any(instr is result.instruction for instr in iter(result.block.instrs)))
    else:
        member = position.matches(result.artifact, result.block, result.instruction)
    if not member:
        return EntryDomainCallPreservationFailure8616.CALLER_BINDING_MISMATCH
    instruction = result.instruction
    if (
        instruction.op != "CALL"
        or type(result.callsite_addr) is not int
        or operator.ne(instruction.addr, result.callsite_addr)
    ):
        return EntryDomainCallPreservationFailure8616.CALLER_BINDING_MISMATCH
    return None


@cython.ccall
def _callsite_entry_failure_8616(
    result: EntryDomainCallPreservation8616,
) -> EntryDomainCallPreservationFailure8616 | None:
    """Rebind the decoded native callsite entry to this exact callsite."""
    entry = result.entry
    index = result.index
    if type(index) is not DecodedDirectCallsiteIndex8616 or not index.stats.closed:
        return EntryDomainCallPreservationFailure8616.CALLSITE_UNPROVEN
    if type(entry) is not DecodedDirectCallsite8616:
        return EntryDomainCallPreservationFailure8616.CALLSITE_UNPROVEN
    if (
        operator.ne(entry.callsite_addr, result.callsite_addr)
        or operator.ne(entry.caller_start, result.boundary.addr)
        or entry.is_far
        or type(entry.target_addr) is not int
        or entry not in index.for_target(entry.target_addr)
    ):
        return EntryDomainCallPreservationFailure8616.CALLSITE_UNPROVEN
    return None


@cython.ccall
def _callee_dependency_failure_8616(
    callee: SegmentEffectClosureResult8616,
) -> EntryDomainCallPreservationFailure8616 | None:
    """Require the callee's own call census to carry bound complete proofs.

    The closure admits supplied nested proofs only when each is a complete
    ``SegmentCallPreservationResult8616`` bound to the identical callee
    artifact; this census additionally requires one such proof for every
    callsite the callee itself records, so an uncensused nested call is
    refused instead of inherited silently.
    """
    bound: object
    proof: object
    site: object
    census = frozenset(callee.callsite_addrs)
    if not census:
        return None
    artifact = callee.coverage.artifact
    by_site: dict[cython.longlong, list[SegmentCallPreservationResult8616]] = {}
    for proof in callee.state.call_preservations:
        if not (
            type(proof) is SegmentCallPreservationResult8616
            and type(proof.caller) is IRBoundaryCoverageResult8616
            and proof.caller.artifact is artifact
            and type(proof.callsite_addr) is int
            and proof.callsite_addr in census
        ):
            return EntryDomainCallPreservationFailure8616.DEPENDENCY_UNPROVEN
        by_site.setdefault(proof.callsite_addr, []).append(proof)
    from .scoped_return_reachability import authenticated_return_call_segments_8616

    current = authenticated_return_call_segments_8616(artifact, callee.state.invocation_scope, callee.coverage.scoped_view)
    if current != callee.state.return_call_retentions:
        return EntryDomainCallPreservationFailure8616.DEPENDENCY_UNPROVEN
    for site in census:
        bound = by_site.get(site)
        if bound is None and site in current:
            continue
        if bound is None and site in callee.state.probe_call_retentions:
            # A byte-proven stack-probe callsite is classified by its
            # template certificate (no RET-based closure can exist for its
            # ``jmp cx`` tail); the retention on the state is that
            # certificate's retained form.
            continue
        if bound is None or len(bound) != 1:
            return EntryDomainCallPreservationFailure8616.DEPENDENCY_UNPROVEN
        if not bound[0].complete_for(callee.state.invocation_scope):
            return EntryDomainCallPreservationFailure8616.DEPENDENCY_UNPROVEN
    return None


@cython.ccall
def _operand_target_failure_8616(
    result: EntryDomainCallPreservation8616,
) -> EntryDomainCallPreservationFailure8616 | None:
    """Rebind the call operand to the proven full-width callee address.

    A CONST operand binds only by exact full-width equality with the bound
    callee artifact. A symbolic operand must still carry a complete
    Semantics-owned binding against the *encoded* target recovered from the
    retained decoded instruction bytes — never the canonicalized index
    target — and the bound callee address must be a member of the proven
    candidate window for this callsite.
    """
    window: object
    instruction = result.instruction
    target = instruction.args[0] if instruction.args else None
    entry = result.entry
    if (
        not isinstance(target, IRValue)
        or type(entry) is not DecodedDirectCallsite8616
        or result.target_addr is None
    ):
        return EntryDomainCallPreservationFailure8616.TARGET_MISMATCH
    window = _callsite_window_8616(result.boundary.project, entry)
    if window is None or result.target_addr not in window[2]:
        return EntryDomainCallPreservationFailure8616.TARGET_MISMATCH
    if target.space is MemSpace.CONST:
        if type(target.const) is not int or operator.ne(target.const, result.target_addr):
            return EntryDomainCallPreservationFailure8616.TARGET_MISMATCH
        return None
    binding = result.binding
    # Defer the Semantics binding owner until validation time for the same
    # package initialization-order reason as the production path.
    from inertia.semantics.direct_near_call_target_binding import (
        DirectNearCallTargetBinding8616,
    )

    if (
        not isinstance(binding, DirectNearCallTargetBinding8616)
        or not binding.complete
        or operator.ne(binding.callsite_addr, result.callsite_addr)
        or operator.ne(binding.target_addr, window[1])
    ):
        return EntryDomainCallPreservationFailure8616.TARGET_MISMATCH
    return None


def _preservation_accounting_failure_8616(
    result: EntryDomainCallPreservation8616,
) -> EntryDomainCallPreservationFailure8616 | None:
    """Preserve a stored refusal or reject a malformed fact ledger before replay."""
    counts = (
        result.raw_fact_count,
        result.normalized_fact_count,
        result.classified_fact_count,
        result.materialized_count,
        result.failure_count,
    )
    if result.failure is not None:
        if type(result.failure) is not EntryDomainCallPreservationFailure8616:
            return EntryDomainCallPreservationFailure8616.ACCOUNTING_INCOMPLETE
        if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
            import sys as _sys
            print(f"[edcp-dbg] site={result.callsite_addr:#x} STORED failure={result.failure}", file=_sys.stderr, flush=True)
        return result.failure
    if counts != (1, 1, 1, 1, 0) or any(type(count) is not int for count in iter(counts)):
        if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
            import sys as _sys
            print(f"[edcp-dbg] site={result.callsite_addr:#x} ACCOUNTING counts={counts}", file=_sys.stderr, flush=True)
        return EntryDomainCallPreservationFailure8616.ACCOUNTING_INCOMPLETE
    return None


def _preservation_failure_8616(
    result: EntryDomainCallPreservation8616,
) -> EntryDomainCallPreservationFailure8616 | None:
    """Revalidate one bound callsite proof from its retained evidence."""
    failure = _preservation_accounting_failure_8616(result)
    if failure is not None:
        return failure
    failure = _caller_surface_failure_8616(result)
    if failure is not None:
        if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
            import sys as _sys
            print(f"[edcp-dbg] site={result.callsite_addr:#x} caller_surface={failure}", file=_sys.stderr, flush=True)
        return failure
    failure = _callsite_entry_failure_8616(result)
    if failure is not None:
        if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
            import sys as _sys
            print(f"[edcp-dbg] site={result.callsite_addr:#x} callsite_entry={failure}", file=_sys.stderr, flush=True)
        return failure
    if result.callee is None and result.selector_projection is not None:
        _sel = _selector_cs_preservation_failure_8616(result)
        if __debug__ and _sel is not None and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
            import sys as _sys
            print(f"[edcp-dbg] site={result.callsite_addr:#x} selector_cs={_sel}", file=_sys.stderr, flush=True)
        return _sel
    failure = _callee_chain_failure_8616(result)
    if failure is not None and __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
        import sys as _sys
        print(f"[edcp-dbg] site={result.callsite_addr:#x} callee_chain={failure}", file=_sys.stderr, flush=True)
    return failure



def _selector_batch_record_bound_8616(
    record: EntryDomainCallPreservation8616, scope: DeclaredSegmentInvariant,
) -> cython.bint:
    """Check the exact offered CS-only record without invoking scalar authority."""
    link: object
    projection: object
    counts = (record.raw_fact_count, record.normalized_fact_count, record.classified_fact_count,
              record.materialized_count, record.failure_count)
    if record.failure is not None or record.entry is None or counts != (1, 1, 1, 1, 0):
        return False
    if any(type(count) is not int for count in iter(counts)):
        return False
    projection = record.selector_projection
    link = scope.root_link
    if projection is None or projection.scope is not scope or link is None:
        return False
    if (record.artifact is not link.artifact or record.boundary is not link.boundary
            or record.boundary.project is not scope.project or record.invocation_scope is not None):
        return False
    if (projection.block is not record.block or projection.instruction is not record.instruction
            or operator.ne(projection.callsite_addr, record.callsite_addr) or operator.ne(projection.target_addr, record.target_addr)):
        return False
    return (record.binding is None or record.binding.selector_binding is projection)


@cython.ccall
def _selector_batch_operand_matches_8616(
    original: EntryDomainCallPreservation8616, fresh: EntryDomainCallPreservation8616,
) -> cython.bint:
    """Compare the offered operand theorem with the freshly native-bound result."""
    if fresh.failure is not None:
        return False
    if original.binding is None or fresh.binding is None:
        return original.binding is fresh.binding
    old, new = original.binding, fresh.binding
    return (type(old) is type(new) and old.invocation is None and new.invocation is None
            and old == new and old.stats.closed)


@cython.ccall
def _selector_batch_record_facts_8616(record: EntryDomainCallPreservation8616) -> object:
    """Detach record and operand fields; shared indices are captured separately."""
    from .declared_selector_scoped_callee import (
        _binding_facts,
        _entry_facts,
        scoped_selector_record_facts_8616,
    )

    if record.callee is not None:
        return scoped_selector_record_facts_8616(record)
    return (id(record), id(record.artifact), id(record.boundary), id(record.block),
            id(record.instruction), id(record.index), _entry_facts(record.entry),
            id(record.selector_binding), id(record.invocation_scope), record.callsite_addr,
            record.target_addr, record.failure, record.raw_fact_count, record.normalized_fact_count,
            record.classified_fact_count, record.materialized_count, record.failure_count,
            id(record.helper_evidence),
            _binding_facts(record.binding, set()))


@cython.ccall
def _selector_batch_index_facts_8616(
    records: object, project: object,
) -> object:
    """Capture all shared native indices before the first operand callback."""
    record: object
    from .declared_selector_call_preservation import _charge_collection_8616, _index_facts_8616

    indices: dict[cython.longlong, tuple[object, ...]] = {}
    for record in records:
        if id(record.index) in indices:
            continue
        if type(record.index) is not DecodedDirectCallsiteIndex8616:
            return None
        facts = _index_facts_8616(record.index)
        if not _charge_collection_8616(project, cast(int, facts[-1])):
            return None
        indices[id(record.index)] = facts
    return indices


def consume_entry_selector_call_preservation_batch_8616(
    records: object, scope: DeclaredSegmentInvariant,
) -> tuple[cython.bint, ...]:
    """Freshly authenticate many selector records with one shared native dependency seal.

    Native operand preparation precedes the canonical CS batch. Final record,
    index and operand comparisons are pure; no admission survives this call.
    Existing full-callee records retain their ordinary scalar contract.
    """
    indices: object
    projection: object
    item: object
    record: object
    slot: object
    from .declared_selector_call_preservation import (
        _bound_record_8616,
        _charge_collection_8616,
        _PreparedCall8616,
        _seal_call_8616,
    )
    from .declared_selector_invariant import consume_declared_selector_cs_preservation_batch_8616
    from .declared_selector_scoped_callee import (
        scoped_selector_facts_work_8616,
    )

    with segment_call_dependency_traversal_scope_8616():
        verdicts = [False] * len(records)
        before = tuple(_selector_batch_record_facts_8616(record) for record in iter(records))
        units = scoped_selector_facts_work_8616(before)
        indices = _selector_batch_index_facts_8616(records, scope.project)
        if indices is None or not _charge_collection_8616(scope.project, units):
            return tuple(verdicts)
        prepared: dict[cython.longlong, _PreparedCall8616] = {}
        for slot, record in enumerate(records):
            if not _selector_batch_record_bound_8616(record, scope):
                continue
            if record.callee is not None:
                verdicts[slot] = record.complete_for_selector(scope)
                continue
            projection = record.selector_projection
            assert projection is not None
            assert record.entry is not None
            offered = _bound_record_8616(
                scope.project, scope, record.index, record.entry, projection, None,
                index_facts=indices[id(record.index)])
            if isinstance(offered, _PreparedCall8616):
                prepared[slot] = offered
        slots = tuple(slot for slot, valid in builtins.iter(enumerate(verdicts)) if valid or slot in prepared)
        admitted = consume_declared_selector_cs_preservation_batch_8616(
            scope.project, tuple(cast("DeclaredSelectorCallsite8616", records[slot].selector_projection)
                                 for slot in iter(slots)))
        admitted_by_slot = dict(zip(slots, admitted, strict=True))
        index_current = operator.eq(indices, _selector_batch_index_facts_8616(records, scope.project))
        verdicts = [valid and admitted_by_slot.get(slot, False) and index_current
                    for slot, valid in builtins.iter(enumerate(verdicts))]
        for slot, item in prepared.items():
            fresh = _seal_call_8616(scope.project, item, admitted_by_slot[slot], index_admitted=index_current)
            verdicts[slot] = _selector_batch_operand_matches_8616(records[slot], fresh)
        if (not _charge_collection_8616(scope.project, units)
                or operator.ne(before, tuple(_selector_batch_record_facts_8616(record) for record in iter(records)))):
            return tuple(False for _ in iter(records))
        return tuple(verdicts)


@cython.ccall
def _selector_cs_preservation_failure_8616(
    result: EntryDomainCallPreservation8616,
) -> EntryDomainCallPreservationFailure8616 | None:
    """Consume only the declared root's exact CS judgement after operand callbacks."""
    failure: object
    projection: object
    from .declared_selector_invariant import consume_declared_selector_cs_preservation_8616

    projection = result.selector_projection
    if projection is None or projection.scope.root_link is None:
        return EntryDomainCallPreservationFailure8616.CALLER_BINDING_MISMATCH
    link = projection.scope.root_link
    if (link.artifact is not result.artifact or link.boundary is not result.boundary
            or projection.scope.project is not result.boundary.project):
        return EntryDomainCallPreservationFailure8616.CALLER_BINDING_MISMATCH
    if (projection.block is not result.block or projection.instruction is not result.instruction
            or operator.ne(projection.callsite_addr, result.callsite_addr) or operator.ne(projection.target_addr, result.target_addr)):
        return EntryDomainCallPreservationFailure8616.CALLER_BINDING_MISMATCH
    if (result.invocation_scope is not None
            or (result.binding is not None and result.binding.selector_binding is not projection)):
        return EntryDomainCallPreservationFailure8616.CALLER_BINDING_MISMATCH
    failure = _operand_target_failure_8616(result)
    if failure is not None:
        return failure
    if not consume_declared_selector_cs_preservation_8616(result.boundary.project, projection):
        return EntryDomainCallPreservationFailure8616.CS_NOT_PRESERVED
    return None


@cython.ccall
def _callee_complete_in_scope_8616(
    result: EntryDomainCallPreservation8616, callee: SegmentEffectClosureResult8616,
) -> cython.bint:
    """Authenticate exact registered or raw transport before consuming effects."""
    callee_scope: object
    caller_scope: object
    parent_surface: object
    from .real16_invocation_domain import (
        Real16CallChainLink8616,
        Real16InvocationDomain8616,
        _retained_parent_census_surface_8616,
        real16_scope_crosses_call_8616,
        same_real16_entry_scope_8616,
    )

    callee_scope = callee.state.invocation_scope
    if callee_scope is None:
        return callee.complete
    if result.selector_projection is not None:
        return False
    caller_scope = result.required_scope
    if caller_scope is None:
        return False
    if caller_scope.coverage is None:
        if type(callee_scope) is not Real16InvocationDomain8616:
            return False
        link = callee_scope.chain
        parent_surface = _retained_parent_census_surface_8616(caller_scope)
        return (
            type(link) is Real16CallChainLink8616
            and parent_surface is not None
            and parent_surface[0] is result.artifact
            and parent_surface[1] is result.boundary
            and link.callsite_artifact is result.artifact
            and link.callsite_boundary is result.boundary
            and operator.eq(link.parent.callsite_addr, result.callsite_addr)
            and result.entry is not None
            and _transported_edge_bound_8616(result.boundary.project, link.callsite, result.entry)
            # The current child derivation forces its parent after native
            # callbacks. Enroll both before checking caller identity so
            # the same traversal can revalidate their live channels.
            and callee_scope.complete
            and same_real16_entry_scope_8616(caller_scope, link.parent)
            and link.complete
            and callee.complete_for(callee_scope)
        )
    if caller_scope.coverage.artifact is not result.artifact:
        return False
    return real16_scope_crosses_call_8616(
        caller_scope, callee_scope, caller_scope.coverage, result.callsite_addr,
    ) and callee.complete_for(callee_scope)


@cython.ccall
def _byte_proven_probe_target_8616(project: object, target: object) -> cython.bint:
    """Whether the live bytes at ``target`` prove a stack-probe helper template.

    Re-verified against current project bytes on every call — the same
    authority the entry-domain helper certificate uses — so a changed helper
    body revokes this classification instead of borrowing a stale one.
    """
    from inertia.semantics.compiler_helpers import (
        CompilerHelperEvidenceKind8616,
        identify_x86_16_compiler_helper_at_8616,
    )

    if type(target) is not int:
        return False
    evidence = identify_x86_16_compiler_helper_at_8616(project, target)
    return evidence is not None and operator.ne(evidence.addr, target) is False and evidence.kind in (
        CompilerHelperEvidenceKind8616.STACK_PROBE,
        CompilerHelperEvidenceKind8616.STACK_PROBE_FAR,
    )


@cython.ccall
def _stack_probe_helper_evidence_8616(
    project: object, result: EntryDomainCallPreservation8616,
) -> CompilerHelperEvidence8616 | None:
    """Re-verify byte-proven stack-probe identity for a callee-less callsite.
    The matched template's literal guarded-branch displacement bytes certify
    that its failure exits bypass the returning ``mov sp, bx; jmp cx`` /
    far-return tail, and the body writes no segment register, so every
    segment identity survives the call on the only returning path. The
    helper's caller-visible stack effect is owned separately by the
    call-stack position proof; this certificate covers segment
    preservation only.
    """
    entry: object
    evidence: object
    expected_far: object
    window: object
    from inertia.semantics.compiler_helpers import (
        CompilerHelperEvidenceKind8616,
        identify_x86_16_compiler_helper_at_8616,
    )

    entry = result.entry
    target = result.target_addr
    if entry is None or type(target) is not int:
        return None
    window = _callsite_window_8616(project, entry)
    if window is None or target not in window[2]:
        return None
    evidence = identify_x86_16_compiler_helper_at_8616(project, target)
    if evidence is None or operator.ne(evidence.addr, target):
        return None
    expected_far = {
        CompilerHelperEvidenceKind8616.STACK_PROBE: False,
        CompilerHelperEvidenceKind8616.STACK_PROBE_FAR: True,
    }.get(evidence.kind)
    if expected_far is None or operator.ne(entry.is_far, expected_far):
        return None
    return evidence


@cython.ccall
def _helper_chain_failure_8616(
    result: EntryDomainCallPreservation8616,
) -> EntryDomainCallPreservationFailure8616 | None:
    """Revalidate the retained probe identity and byte-bound call target.

    Matching bytes identify a helper only if every legal fetch selector
    reaches the same target after 16-bit IP wrap. This keeps the whole fetch
    window on purpose: the entry-jump theorem still quantifies over it for a
    discharged call, so the certificate may not narrow to the selectors that
    reach the target before the theorem carries that set.
    """
    from inertia.frontend.x86_16.near_call_selector_window import (
        NearCallSelectorWindowFailure8616,
        near_call_uniform_fetch_bounds_8616,
    )

    coordinates: object
    entry: object
    fresh: object
    fresh = _stack_probe_helper_evidence_8616(result.boundary.project, result)
    if fresh is None or operator.ne(fresh, result.helper_evidence):
        return EntryDomainCallPreservationFailure8616.CALLEE_UNRESOLVED
    entry = result.entry
    assert entry is not None  # bound by the callsite-entry check above
    coordinates = entry.bound_near_coordinates(result.boundary)
    if coordinates is None:
        return EntryDomainCallPreservationFailure8616.TARGET_MISMATCH
    bounds = near_call_uniform_fetch_bounds_8616(
        entry.callsite_addr, coordinates[0], coordinates[1],
    )
    if isinstance(bounds, NearCallSelectorWindowFailure8616):
        return EntryDomainCallPreservationFailure8616.SELECTOR_WINDOW_UNPROVED
    return None


@cython.ccall
def _callee_chain_failure_8616(
    result: EntryDomainCallPreservation8616,
) -> EntryDomainCallPreservationFailure8616 | None:
    """Revalidate the callee side: artifact, window, closure, operand, CS."""
    callee: object
    dependency_failure: object
    operand_failure: object
    window: object
    entry = cast(DecodedDirectCallsite8616, result.entry)
    callee = result.callee
    if type(callee) is not SegmentEffectClosureResult8616:
        if callee is None and result.helper_evidence is not None:
            return _helper_chain_failure_8616(result)
        return EntryDomainCallPreservationFailure8616.CALLEE_UNRESOLVED
    if callee.coverage.boundary.project is not result.boundary.project:
        return EntryDomainCallPreservationFailure8616.CALLEE_UNRESOLVED
    window = _callsite_window_8616(result.boundary.project, entry)
    if (
        window is None
        or type(callee.coverage.artifact) is not IRFunctionArtifact
        or callee.coverage.artifact.function_addr not in window[2]
        or operator.ne(result.target_addr, callee.coverage.artifact.function_addr)
    ):
        return EntryDomainCallPreservationFailure8616.TARGET_MISMATCH
    if not _callee_complete_in_scope_8616(result, callee):
        return EntryDomainCallPreservationFailure8616.CALLEE_INCOMPLETE
    dependency_failure = _callee_dependency_failure_8616(callee)
    if dependency_failure is not None:
        return dependency_failure
    operand_failure = _operand_target_failure_8616(result)
    if operand_failure is not None:
        return operand_failure
    if _CS_REGISTER_8616 not in _callee_preserved_registers_8616(callee):
        return EntryDomainCallPreservationFailure8616.CS_NOT_PRESERVED
    return None


@cython.ccall
def _refused_result_8616(
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    block: IRBlock,
    instruction: IRInstr,
    index: object,
    entry: DecodedDirectCallsite8616 | None,
    callee: SegmentEffectClosureResult8616 | None,
    callsite_addr: object,
    target_addr: int | None,
    failure: EntryDomainCallPreservationFailure8616,
) -> EntryDomainCallPreservation8616:
    """Build one refused callsite record retaining the evidence gathered."""
    if index is None:
        index = DecodedDirectCallsiteIndex8616(
            {}, DecodedDirectCallsiteIndexStats8616(0, 0, 0, 0, 0), (),
        )
    return EntryDomainCallPreservation8616(
        artifact=artifact,
        boundary=boundary,
        block=block,
        instruction=instruction,
        index=index,
        entry=entry,
        callee=callee,
        binding=None,
        callsite_addr=callsite_addr if callsite_addr is not None else -1,
        target_addr=target_addr,
        failure=failure,
        raw_fact_count=1,
        normalized_fact_count=1,
        classified_fact_count=0,
        materialized_count=0,
        failure_count=1,
    )


@cython.ccall
def _decoded_instruction_map_8616(
    boundary: ExactFunctionRangeBoundary8616,
) -> object:
    """Map each decoded native instruction of the boundary by its address."""
    block: object
    instruction: object
    decoded: dict[cython.longlong, object] = {}
    for block in boundary.blocks:
        insns = cast(_CapstoneDisassembly8616, cast(_DecodedBlock8616, block).capstone).insns
        for instruction in insns:
            address = cast(_DecodedCallsiteInstruction8616, instruction).address
            if type(address) is int:
                decoded[address] = instruction
    return decoded


def _decoded_entry_for_callsite_8616(
    index: DecodedDirectCallsiteIndex8616,
    boundary: ExactFunctionRangeBoundary8616,
    decoded_by_addr: object,
    callsite_addr: cython.longlong,
    resolver: DirectCallTargetResolver8616,
) -> DecodedDirectCallsite8616 | None:
    """Return the unique indexed near-call entry for one exact callsite."""
    instruction: object
    instruction = decoded_by_addr.get(callsite_addr)
    if instruction is None:
        return None
    resolved = resolver(instruction)
    target_addr = (
        resolved.target_addr if isinstance(resolved, DecodedFarCallTarget8616) else resolved
    )
    if type(target_addr) is not int:
        return None
    entries = tuple(
        entry
        for entry in builtins.iter(index.for_target(target_addr))
        if operator.eq(entry.callsite_addr, callsite_addr)
        and operator.eq(entry.caller_start, boundary.addr)
        and not entry.is_far
    )
    return entries[0] if len(entries) == 1 else None


@cython.ccall
def _declared_boundary_for_8616(
    project: object,
    function_addr: cython.longlong,
    admission: DeclaredFunctionEntryAdmission8616,
) -> ExactFunctionRangeBoundary8616 | None:
    """Select declared bounds without granting entry or native-byte proof.

    A matching retained census keeps its exact identity. Conflicting retained
    bounds or an undecodable declaration refuse rather than rediscovering a
    wider mapped or CFG surface. Consumers still authenticate the declaration
    and native evidence through the ordinary fresh entry-domain proof. An
    extent that stays open without premises closes under the conditional
    indirect edge the declared entry's own seed proves; a caller-transported
    consumer must then re-derive that edge under its own call-row state
    before consuming it, exactly as for any conditional-edge boundary.
    """
    boundary: object
    retained: object
    source: object
    start, end = admission.spec.range_start, admission.spec.range_end
    if type(start) is not int or type(end) is not int or not 0 <= start < end:
        return None
    retained = registered_decoded_callsite_index_8616(project, function_addr)
    if retained is not None:
        retained_boundary: ExactFunctionRangeBoundary8616 = retained.boundary
        if (
            retained_boundary.project is not project or operator.ne(retained_boundary.addr, function_addr)
            or operator.ne(retained_boundary.decode_start, start) or operator.ne(retained_boundary.decode_end, end)
        ):
            return None
        return retained_boundary
    boundary = exact_function_range_boundary_8616(project, start, end)
    if boundary is None:
        from .declared_entry_boundary import declared_entry_boundary_8616

        source = _invocation_premise_source_8616(project)
        if source is None:
            return None
        resolved = declared_entry_boundary_8616(
            project, admission, boot=source.boot, boot_recompute=source.boot_recompute,
        )
        boundary = None if resolved is None else resolved.boundary
    if boundary is None or boundary.project is not project or operator.ne(boundary.addr, function_addr):
        return None
    return boundary


@cython.ccall
def _exact_boundary_for_8616(
    project: object,
    function_addr: cython.longlong,
) -> ExactFunctionRangeBoundary8616 | None:
    """Prefer explicit declared bounds, then existing function-boundary lookup."""
    admission: object
    boundary: object
    candidate: object
    retained: object
    source: object
    witness: object
    # The registry imports the VEX importer, which imports this owner.
    # Boundary lookup is needed only when resolving a live call, after
    # those module contracts have finished initialization.
    from .function_ssa_registry import function_boundary_at_address_8616

    source = _invocation_premise_source_8616(project)
    admission = None if source is None else _function_entry_for_head_8616(source, function_addr)
    if admission is not None:
        return _declared_boundary_for_8616(project, function_addr, admission)
    retained = registered_decoded_callsite_index_8616(project, function_addr)
    if retained is not None:
        boundary = retained.boundary
        if boundary.project is not project or operator.ne(boundary.addr, function_addr):
            return None
        return boundary
    candidate = function_boundary_at_address_8616(project, function_addr)
    boundary = candidate if isinstance(candidate, ExactFunctionRangeBoundary8616) else None
    if boundary is None and candidate is not None:
        witness = capture_function_boundary_8616(project, candidate)
        if witness is not None:
            boundary = restore_function_boundary_8616(project, witness)
    if boundary is None:
        boundary = mapped_entry_function_boundary_8616(project, function_addr)
    if (
        boundary is None
        or boundary.project is not project
        or operator.ne(boundary.addr, function_addr)
    ):
        return None
    return boundary


@cython.ccall
def _retained_nested_proof_8616(
    project: object,
    coverage: IRBoundaryCoverageResult8616,
    boundary: ExactFunctionRangeBoundary8616,
    index: DecodedDirectCallsiteIndex8616,
    callsite_addr: cython.longlong,
    window: object,
    resolution: _CalleeResolution8616,
    invocation_scope: Real16InvocationDomain8616 | None = None,
) -> SegmentCallPreservationResult8616 | None:
    """Reuse a complete retained callsite proof for this exact surface.

    A retained proof is admitted only when it binds every identity the
    fresh recursion would establish: the identical current artifact object,
    the equal boundary census on the identical project, the identical
    retained decoded index object, the same decoded callsite address, a
    resolved callee head inside the current callsite window, and a still
    complete segment-preservation revalidation — the typed
    ``SegmentCallPreservationResult8616`` is itself the modeled-segment
    contract, whose ``complete`` re-runs bounded dependency revalidation
    under the ambient traversal. Entries are retained only from closures
    that proved complete, so retained evidence is acyclic by construction;
    a stale, foreign, mismatched, or incomplete record falls through to the
    ordinary recursion, which refuses honestly instead of borrowing the
    retained claim. Lookups are linear in the callee's own callsite count
    and spend no ``remaining`` budget: reuse performs no resolution.
    """
    entry: object
    proof: object
    artifact = coverage.artifact
    entry = resolution.retained.get(artifact.function_addr)
    if entry is None:
        return None
    retained_artifact, proofs = entry
    if retained_artifact is not artifact:
        return None
    for proof in proofs:
        if not _retained_proof_bound_8616(
            project, artifact, boundary, index, callsite_addr, window, proof
        ):
            continue
        if proof.complete:
            return proof
    return None


@cython.ccall
def _retained_proof_bound_8616(
    project: object,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    index: DecodedDirectCallsiteIndex8616,
    callsite_addr: cython.longlong,
    window: object,
    proof: object,
) -> cython.bint:
    """Bind one retained callsite proof to this exact current surface."""
    if (
        type(proof) is not SegmentCallPreservationResult8616
        or operator.ne(proof.callsite_addr, callsite_addr)
        or type(proof.caller) is not IRBoundaryCoverageResult8616
    ):
        return False
    caller = proof.caller
    if (
        caller.artifact is not artifact
        or operator.ne(caller.boundary, boundary)
        or caller.boundary.project is not project
        or proof.index is not index
    ):
        return False
    return _retained_callee_bound_8616(proof.callee, window)


@cython.ccall
def _retained_callee_bound_8616(
    callee: object,
    window: object,
) -> cython.bint:
    """Bind the retained proof's resolved callee inside the callsite window."""
    if (
        type(callee) is not SegmentEffectClosureResult8616
        or type(callee.coverage) is not IRBoundaryCoverageResult8616
        or type(callee.coverage.artifact) is not IRFunctionArtifact
        or type(callee.coverage.artifact.function_addr) is not int
    ):
        return False
    return callee.coverage.artifact.function_addr in window[2]


@cython.ccall
def _retained_closure_bound_8616(
    project: object,
    callee_addr: cython.longlong,
    closure: object,
    invocation_scope: Real16InvocationDomain8616 | None = None,
    scope_surface: object = None,
) -> cython.bint:
    """Bind a retained closure to this exact callee head on this project.

    Reuse requires the typed closure contract, a caller coverage carrying
    the exact artifact head and boundary census for ``callee_addr`` on the
    identical project, and a still-complete revalidation — the verdict
    re-runs the bounded dependency traversal rather than trusting a
    stored bit. A scoped hit additionally binds every identity the fresh
    resolution would establish, so the key alone is never evidence: the
    identical scope-authenticated raw ``artifact`` object, the identical
    ``boundary`` for a chain-bound entry, the identical consuming entry
    retained on the state, and the scoped view whose own retained scope
    and source surface are those same objects. A coverage-bound entry
    instead requires universal coverage evidence over the identical
    registered artifact. Same callee address under another entry, or a
    stale source, view, or dependency, is never a hit.
    """
    view: object
    if not (
        type(closure) is SegmentEffectClosureResult8616
        and type(closure.coverage) is IRBoundaryCoverageResult8616
        and type(closure.coverage.artifact) is IRFunctionArtifact
        and operator.eq(closure.coverage.artifact.function_addr, callee_addr)
        and type(closure.coverage.boundary) is ExactFunctionRangeBoundary8616
        and operator.eq(closure.coverage.boundary.addr, callee_addr)
        and closure.coverage.boundary.project is project
    ):
        return False
    if invocation_scope is None:
        return closure.complete
    if scope_surface is None:
        return False
    view = closure.coverage.scoped_view
    if invocation_scope.coverage is not None:
        bound = (
            view is None
            and closure.coverage.artifact is scope_surface[0]
        )
    else:
        bound = (
            view is not None
            and view.invocation_scope is invocation_scope
            and view.source_artifact is scope_surface[0]
            and view.boundary is scope_surface[1]
            and closure.coverage.artifact is scope_surface[0]
            and closure.coverage.boundary is scope_surface[1]
        )
    return (
        bound
        and closure.state.invocation_scope is invocation_scope
        and closure.complete_for(invocation_scope)
    )


@cython.ccall
def _nested_invocation_premise_8616(
    project: object,
    coverage: IRBoundaryCoverageResult8616,
    boundary: ExactFunctionRangeBoundary8616,
    callsite_addr: cython.longlong,
) -> Real16InvocationDomain8616 | None:
    """Resolve the caller-head premise for one nested callsite surface.

    The caller of a nested callsite is the registered callee whose closure
    is being assembled, so its domain premise resolves through the shared
    registered-head owner — boot, chained, or enclosed parents — under the
    project-scoped premise session. The returned premise must bind the
    identical artifact object, the identical project, and this exact
    callsite, and must replay complete under the current source authority;
    anything weaker is ``None`` so the callsite keeps its default refusal
    rather than borrowing a premise bound to another surface. No premise
    is derived for an unregistered or identity-divergent head.
    """
    artifact: object
    premise: object
    resolution: object
    source: object
    source = _invocation_premise_source_8616(project)
    if source is None:
        return None
    artifact = coverage.artifact
    if (
        type(artifact) is not IRFunctionArtifact
        or type(boundary) is not ExactFunctionRangeBoundary8616
        or boundary.project is not project
        or operator.ne(boundary.addr, artifact.function_addr)
        or type(callsite_addr) is not int
    ):
        return None
    registered = registered_function_ir_artifact_8616(
        project, artifact.function_addr
    )
    if (
        registered.verdict is not FunctionIRArtifactVerdict8616.PROVEN
        or registered.artifact is not artifact
        or artifact is None
    ):
        return None
    surface = cast(_PremiseResolutionSurface8616, project)
    resolution = _active_premise_resolution_8616(project)
    root = resolution is None
    if resolution is None:
        resolution = _PremiseResolution8616(
            deadline=_active_direct_evidence_deadline_8616(project),
        )
        surface._inertia_entry_domain_premise_resolution_8616 = resolution
    try:
        premise = _registered_invocation_premise_8616(
            project, artifact.function_addr, callsite_addr, source, resolution,
        )
    finally:
        if root:
            surface._inertia_entry_domain_premise_resolution_8616 = None
    if (
        premise is None
        or premise.failure is not None
        or operator.ne(premise.callsite_addr, callsite_addr)
        or premise.coverage is None
    ):
        return None
    if (
        premise.coverage.artifact is not artifact
        or premise.coverage.boundary.project is not project
        or operator.ne(premise.coverage.boundary.addr, boundary.addr)
        or not premise.complete
    ):
        return None
    return premise


@cython.ccall
def _scoped_nested_premise_8616(
    project: object,
    coverage: IRBoundaryCoverageResult8616,
    boundary: ExactFunctionRangeBoundary8616,
    callsite_addr: cython.longlong,
    scope: Real16InvocationDomain8616,
) -> Real16InvocationDomain8616 | None:
    """Derive a per-callsite premise sharing the scoped consuming entry.

    The in-flight caller surface is premise-derivable only through the
    source-bound owner: the same decoded index rows, parent census, and
    retained chain links that authenticate the supplied entry, re-derived
    against this exact callsite coordinate. Reusing the offered scope
    wholesale is refused — its callsite names a different coordinate —
    and patching its callsite field would forge provenance rather than
    re-derive it. A premise bound to another coordinate or to another
    entry provenance is ``None``; ``same_real16_entry_scope_8616``
    decides, never address equality.

    The surface's own in-flight callsite records accompany the premise
    exactly as they did when the consuming entry was first derived:
    interior calls on the censused path require bound evidence, and the
    collection joins the active session so a cyclic path back into this
    head refuses rather than deriving authority from the proof being
    built.
    """
    premise: object
    artifact = coverage.artifact
    records = _surface_call_preservations_8616(project, artifact, boundary)
    premise = entry_domain_invocation_premise_8616(
        project, artifact, boundary, callsite_addr,
        entry_call_preservations=records,
    )
    if (
        premise is None
        or premise.failure is not None
        or operator.ne(premise.callsite_addr, callsite_addr)
        or not premise.complete
    ):
        return None
    from .real16_invocation_domain import same_real16_entry_scope_8616

    return premise if same_real16_entry_scope_8616(premise, scope) else None


def _caller_range_index_8616(
    project: object, index: DecodedDirectCallsiteIndex8616,
    boundary: ExactFunctionRangeBoundary8616, entry: DecodedDirectCallsite8616,
) -> DecodedDirectCallsiteIndex8616:
    """Decode the authenticated parent range when overlapping callers hide its row."""
    if boundary.addr != entry.caller_start or any(
        row.caller_start == entry.caller_start and row.callsite_addr == entry.callsite_addr
        for row in index.for_target(entry.target_addr)
    ):
        return index
    return decoded_callsite_index_for_boundary_8616(
        project, boundary, direct_target_resolver=_premise_target_resolver_8616(project),
    ).index


@cython.ccall
def _chained_nested_prefix_8616(
    project: object, coverage: IRBoundaryCoverageResult8616,
    boundary: ExactFunctionRangeBoundary8616, callsite_addr: cython.longlong,
    scope: Real16InvocationDomain8616,
    prior_proofs: object,
) -> Real16InvocationDomain8616 | None:
    """Replay the retained callee entry up to this call, without collecting itself."""
    prefix: object
    from .real16_invocation_domain import (
        Real16CallChainLink8616,
        prove_fresh_real16_chained_invocation_domain_8616,
        same_real16_entry_scope_8616,
    )

    chain = scope.chain
    if (type(chain) is not Real16CallChainLink8616
            or chain.callee_artifact is not coverage.artifact
            or chain.callee_boundary is not boundary):
        return None
    prefix = prove_fresh_real16_chained_invocation_domain_8616(
        project, None, callsite_addr, boot=scope.boot, boot_recompute=scope.boot_recompute,
        chain=chain, call_preservations=prior_proofs,
        entry_call_preservations=scope.entry_call_preservations,
        declared_services=scope.declared_services,
    )
    return prefix if prefix is not None and same_real16_entry_scope_8616(prefix, scope) else None


def _construct_chained_nested_scope_8616(
    project: object, coverage: IRBoundaryCoverageResult8616,
    boundary: ExactFunctionRangeBoundary8616, entry: DecodedDirectCallsite8616,
    scope: Real16InvocationDomain8616,
    prior_proofs: object,
) -> tuple[_RawCalleeRoute8616, DirectNearCallTargetBinding8616 | None, Real16InvocationDomain8616 | None]:
    """Intake a nested callee before constructing its caller prefix exactly once."""
    callee_boundary: object
    constructed: object
    encoded: object
    raw: object
    selected: object
    source: object
    from inertia.semantics.direct_near_call_target_binding import (
        _construct_direct_near_call_target_binding_from_decoded_8616,
    )

    from .real16_invocation_domain import (
        Real16CallChainLink8616,
        _construct_declared_chained_invocation_domain_8616,
        _DeclaredCallChainConstruction8616,
        _DeclaredInvocationConstruction8616,
        real16_native_census_import_8616,
    )

    chain = scope.chain
    if (type(chain) is not Real16CallChainLink8616 or chain.callee_artifact is not coverage.artifact
        or chain.callee_boundary is not boundary):
        return _RawCalleeRoute8616.REFUSED, None, None
    source = _invocation_premise_source_8616(project)
    encoded = entry.encoded_near_coordinates()
    if source is None or encoded is None:
        return _RawCalleeRoute8616.REFUSED, None, None
    index = _caller_range_index_8616(project, source.callsite_index, boundary, entry)
    rows = tuple(row for row in builtins.iter(index.for_target(entry.target_addr))
                 if operator.eq(row.caller_start, entry.caller_start) and _transported_edge_bound_8616(project, row, entry))
    calls = [(block, row) for block in iter(coverage.artifact.blocks) for row in iter(block.instrs)
             if row.op == "CALL" and operator.eq(row.addr, entry.callsite_addr)]
    if len(rows) != 1 or len(calls) != 1:
        return _RawCalleeRoute8616.REFUSED, None, None
    target = encoded[1]
    callee_boundary = _scoped_callee_boundary_8616(project, target, entry, caller_scope=scope)
    if callee_boundary is None or len(callee_boundary.conditional_edges) > 1:
        return _RawCalleeRoute8616.REFUSED, None, None
    raw = real16_native_census_import_8616(project, callee_boundary)
    if raw is None or direct_evidence_deadline_expired_8616(project):
        return _RawCalleeRoute8616.REFUSED, None, None
    if not any(block.refusals or any(row.op == "CALL" for row in iter(block.instrs)) for block in iter(raw.blocks)):
        return _RawCalleeRoute8616.UNIVERSAL_BODY, None, None
    selected = _chain_callee_surface_8616(project, raw, callee_boundary, entry)
    if selected is None:
        return _RawCalleeRoute8616.REFUSED, None, None
    raw, callee_boundary = selected
    block, instruction = calls[0]

    def bind(factory: Callable[[], Real16CallInvocation8616 | None]) -> DirectNearCallTargetBinding8616:
        """Run current native gates before the sole IR-owned caller construction."""
        return _construct_direct_near_call_target_binding_from_decoded_8616(
            project, block=block, instruction=instruction, decoded=rows[0], factory=factory,
        )

    request = _DeclaredCallChainConstruction8616(
        _DeclaredInvocationConstruction8616(
            project, chain, entry.callsite_addr, scope.boot, scope.boot_recompute,
            entry_call_preservations=scope.entry_call_preservations,
            declared_services=scope.declared_services, call_preservations=prior_proofs,
            required_scope=scope,
        ), index, rows[0], block, raw, callee_boundary, bind,
    )
    constructed = _construct_declared_chained_invocation_domain_8616(request)
    if constructed is None:
        return _RawCalleeRoute8616.REFUSED, None, None
    binding, callee_scope = constructed
    return _RawCalleeRoute8616.SCOPED_BODY, binding, callee_scope


@cython.ccall
def _chained_nested_callsite_proof_8616(
    project: object, coverage: IRBoundaryCoverageResult8616,
    boundary: ExactFunctionRangeBoundary8616, index: DecodedDirectCallsiteIndex8616,
    entry: DecodedDirectCallsite8616, window: object,
    resolution: _CalleeResolution8616, scope: Real16InvocationDomain8616,
    prior_proofs: object,
) -> SegmentCallPreservationResult8616 | None:
    """Construct scoped nested edges once; keep universal target handling intact."""
    binding: object
    callee_scope: object
    closure: object
    encoded: object
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    encoded = entry.encoded_near_coordinates()
    if encoded is None or (len(window[2]) == 1 and operator.ne(window[2][0], encoded[1])):
        return None
    if len(window[2]) != 1:
        return _ordinary_chained_nested_callsite_proof_8616(
            project, coverage, boundary, index, entry, window, resolution, scope, prior_proofs,
        )
    route, binding, callee_scope = _construct_chained_nested_scope_8616(
        project, coverage, boundary, entry, scope, prior_proofs,
    )
    if route is _RawCalleeRoute8616.UNIVERSAL_BODY:
        return _ordinary_chained_nested_callsite_proof_8616(
            project, coverage, boundary, index, entry, window, resolution, scope, prior_proofs,
        )
    if (binding is None or binding.invocation is None or callee_scope is None
        or _resolution_deadline_expired_8616(project, resolution.deadline)):
        return None
    prefix = binding.invocation.premise
    closure, _failure = _callee_closure_8616(
        project, window[2][0], resolution, invocation_scope=callee_scope, callsite=entry,
    )
    if closure is None:
        return None
    closure = _verified_return_closure_8616(
        project, coverage.artifact, boundary, entry, closure, callee_scope, resolution,
    )
    proof = prove_segment_call_preservation_8616(coverage, closure, index, entry.callsite_addr, invocation=prefix)
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    return proof if proof.complete_for(scope) else None


def _ordinary_chained_nested_callsite_proof_8616(
    project: object, coverage: IRBoundaryCoverageResult8616,
    boundary: ExactFunctionRangeBoundary8616, index: DecodedDirectCallsiteIndex8616,
    entry: DecodedDirectCallsite8616, window: object,
    resolution: _CalleeResolution8616, scope: Real16InvocationDomain8616,
    prior_proofs: object,
) -> SegmentCallPreservationResult8616 | None:
    """Transport a fresh caller prefix to a distinct nested callee scope."""
    closure: object
    prefix: object
    target: object
    from inertia.semantics.direct_near_call_target_binding import (
        _consume_direct_near_call_target_binding_from_decoded_8616,
    )

    prefix = _chained_nested_prefix_8616(
        project, coverage, boundary, entry.callsite_addr, scope, prior_proofs,
    )
    if prefix is None or _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    rows = [(block, row) for block in iter(coverage.artifact.blocks) for row in iter(block.instrs)
            if row.op == "CALL" and operator.eq(row.addr, entry.callsite_addr)]
    if len(rows) != 1:
        return None
    block, instruction = rows[0]
    def retain_entry(invocation: Real16CallInvocation8616) -> cython.bint:
        """Keep entry transport even when the forward target needs no premise."""
        return invocation.complete is True

    binding = _consume_direct_near_call_target_binding_from_decoded_8616(
        project, block=block, instruction=instruction, decoded=entry, invocation=prefix,
        consumer=retain_entry,
    )
    if binding.failure is not None or binding.invocation is None:
        return None
    for target in window[2]:
        route, callee_scope = _raw_callee_call_scope_8616(project, target, entry, prefix, binding)
        if route is _RawCalleeRoute8616.REFUSED:
            continue
        closure, _failure = _callee_closure_8616(
            project, target, resolution, invocation_scope=callee_scope, callsite=entry,
        )
        if closure is None:
            continue
        closure = _verified_return_closure_8616(
            project, coverage.artifact, boundary, entry, closure, callee_scope, resolution,
        )
        proof = prove_segment_call_preservation_8616(
            coverage, closure, index, entry.callsite_addr, invocation=prefix,
        )
        if _resolution_deadline_expired_8616(project, resolution.deadline):
            return None
        if proof.complete_for(scope):
            return proof
    return None


def _scoped_indirect_nested_callsite_proof_8616(
    project: object,
    coverage: IRBoundaryCoverageResult8616,
    boundary: ExactFunctionRangeBoundary8616,
    index: DecodedDirectCallsiteIndex8616,
    callsite_addr: int,
    resolution: _CalleeResolution8616,
    invocation_scope: Real16InvocationDomain8616,
    prior_proofs: object,
) -> SegmentCallPreservationResult8616 | None:
    """Bind a replayed native indirect CALL to a certified callee body."""
    from inertia.semantics.scoped_near_memory_target import (
        ScopedNearMemoryTarget8616,
        ScopedNearMemoryTargetFailure8616,
        prove_scoped_near_memory_target_8616,
    )
    from inertia.semantics.scoped_near_register_target import (
        ScopedNearRegisterTarget8616,
        prove_scoped_near_register_target_8616,
    )

    prefix = _chained_nested_prefix_8616(
        project, coverage, boundary, callsite_addr, invocation_scope, prior_proofs,
    )
    if prefix is None:
        return None
    memory = prove_scoped_near_memory_target_8616(prefix)
    target = (prove_scoped_near_register_target_8616(prefix)
              if memory is ScopedNearMemoryTargetFailure8616.MEMORY_FORM else memory)
    if not isinstance(target, (ScopedNearRegisterTarget8616, ScopedNearMemoryTarget8616)):
        return None
    callee, _failure = _callee_closure_8616(project, target.target_addr, resolution)
    if callee is None or _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    return prove_segment_call_preservation_8616(
        coverage, callee, index, callsite_addr,
        invocation=invocation_scope, indirect_target=target,
    )


@cython.ccall
def _retained_scoped_nested_proof_8616(
    project: object, coverage: IRBoundaryCoverageResult8616,
    scope: Real16InvocationDomain8616, callsite_addr: cython.longlong,
    resolution: _CalleeResolution8616,
) -> SegmentCallPreservationResult8616 | None:
    """Return a retained scoped proof of this row that is complete for this consuming entry.

    A closure rebuilt under another scope of the same callee — its return
    partition after its entry scope — carries the same interior rows. A proof
    an earlier closure of the identical caller artifact retained for this
    exact row is offered before any new derivation, and it counts only when
    its own revalidation under the consuming entry succeeds. Nothing is
    inherited that the consuming scope cannot authenticate.
    """
    for key, closure in resolution.scoped_closures.items():
        if key[0] != coverage.artifact.function_addr:
            continue
        for proof in closure.state.call_preservations:
            if (
                type(proof) is SegmentCallPreservationResult8616
                and proof.caller.artifact is coverage.artifact
                and proof.callsite_addr == callsite_addr
                and proof.failure is None
                and proof.complete_for(scope)
            ):
                return proof
    return None


@cython.ccall
def _nested_callsite_proof_8616(
    project: object,
    coverage: IRBoundaryCoverageResult8616,
    boundary: ExactFunctionRangeBoundary8616,
    index: DecodedDirectCallsiteIndex8616,
    decoded_by_addr: object,
    callsite_addr: cython.longlong,
    resolution: _CalleeResolution8616,
    invocation_scope: Real16InvocationDomain8616 | None = None,
    prior_proofs: object = (),
) -> SegmentCallPreservationResult8616 | None:
    """Prove one nested callsite against its recursively resolved callee.

    A nested callsite whose encoded target escapes the unconditional
    all-fetch-selector window reports ``TARGET_MISMATCH`` on the first
    proof attempt; only then is a genuinely derived caller-head premise
    resolved and re-offered, so the common in-window path spends no
    premise-resolution budget. The premise is consumed by the
    Semantics-owned binding inside the re-proved result and retained on
    the returned record — a premise that cannot discharge the exact
    site/target leaves the original typed refusal standing.

    Under a scoped caller surface the proof cannot even authenticate its
    coverage without an offered entry, so the per-callsite premise is
    derived upfront through the source-bound owner and must share the
    supplied consuming entry; a scope with no derivable premise for this
    coordinate keeps the nested call refused.
    """
    entry: object
    nested: object
    retained: object
    window: object
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    entry = _decoded_entry_for_callsite_8616(
        index, boundary, decoded_by_addr, callsite_addr, resolution.resolver,
    )
    if entry is None:
        decoded = decoded_by_addr.get(callsite_addr)
        if (invocation_scope is not None and invocation_scope.coverage is None
                and decoded is not None and decoded.mnemonic == "call" and 2 <= decoded.size <= 5):
            return _scoped_indirect_nested_callsite_proof_8616(
                project, coverage, boundary, index, callsite_addr, resolution,
                invocation_scope, prior_proofs,
            )
        return None
    window = _callsite_window_8616(project, entry)
    if window is None:
        return None
    if invocation_scope is not None and invocation_scope.coverage is None:
        retained = _retained_scoped_nested_proof_8616(
            project, coverage, invocation_scope, callsite_addr, resolution,
        )
        if retained is not None:
            return retained
        return _chained_nested_callsite_proof_8616(
            project, coverage, boundary, index, entry, window, resolution,
            invocation_scope, prior_proofs,
        )
    retained = _retained_nested_proof_8616(
        project, coverage, boundary, index, callsite_addr, window, resolution,
    )
    if retained is not None:
        return retained
    nested = _resolve_nested_closure_8616(
        project, window, resolution, callsite=entry
    )
    if nested is None or _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    return _complete_nested_callsite_proof_8616(
        project,
        coverage,
        boundary,
        index,
        callsite_addr,
        nested,
        resolution,
        invocation_scope,
    )


@cython.ccall
def _complete_nested_callsite_proof_8616(
    project: object,
    coverage: IRBoundaryCoverageResult8616,
    boundary: ExactFunctionRangeBoundary8616,
    index: DecodedDirectCallsiteIndex8616,
    callsite_addr: cython.longlong,
    nested: SegmentEffectClosureResult8616,
    resolution: _CalleeResolution8616,
    invocation_scope: object,
) -> SegmentCallPreservationResult8616 | None:
    """Finish a nested proof under the exact invocation and deadline scopes."""
    invocation: object
    retried: object
    invocation = None
    if coverage.scoped_view is not None:
        if invocation_scope is None:
            return None
        invocation = _scoped_nested_premise_8616(
            project, coverage, boundary, callsite_addr, invocation_scope,
        )
        if invocation is None or _resolution_deadline_expired_8616(project, resolution.deadline):
            return None
    proof = prove_segment_call_preservation_8616(
        coverage, nested, index, callsite_addr, invocation=invocation,
    )
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return None
    if (
        invocation is None
        and proof.failure is SegmentCallPreservationFailure8616.TARGET_MISMATCH
    ):
        retried = _retried_nested_proof_8616(
            project, coverage, boundary, index, callsite_addr, nested,
            invocation_scope,
        )
        if retried is not None:
            return retried
    return proof if proof.complete_for(invocation_scope) else None


@cython.ccall
def _resolve_nested_closure_8616(
    project: object,
    window: object,
    resolution: _CalleeResolution8616,
    callsite: DecodedDirectCallsite8616 | None = None,
) -> SegmentEffectClosureResult8616 | None:
    """Resolve the first available closure; the caller verifies completeness.

    ``callsite`` is the independently authenticated decoded row for the
    exact edge being resolved; it is transported into each candidate so
    the premise-bound import names the actual transporting edge.
    """
    nested: object
    candidate_addr: object
    nested = None
    for candidate_addr in window[2]:
        nested = _callee_closure_8616(
            project, candidate_addr, resolution, callsite=callsite
        )[0]
        if nested is not None:
            break
    return nested


@cython.ccall
def _retried_nested_proof_8616(
    project: object,
    coverage: IRBoundaryCoverageResult8616,
    boundary: ExactFunctionRangeBoundary8616,
    index: DecodedDirectCallsiteIndex8616,
    callsite_addr: cython.longlong,
    nested: SegmentEffectClosureResult8616,
    invocation_scope: Real16InvocationDomain8616 | None,
) -> SegmentCallPreservationResult8616 | None:
    """Re-prove a TARGET_MISMATCH universal nested call under a derived premise."""
    premise: object
    premise = _nested_invocation_premise_8616(
        project, coverage, boundary, callsite_addr,
    )
    if premise is None:
        return None
    retried = prove_segment_call_preservation_8616(
        coverage, nested, index, callsite_addr, invocation=premise,
    )
    return retried if retried.complete_for(invocation_scope) else None


@cython.ccall
def _callee_artifact_and_boundary_8616(
    project: object,
    callee_addr: cython.longlong,
    callsite: DecodedDirectCallsite8616 | None = None,
) -> object:
    """Resolve one callee artifact and its exact boundary, importing on demand.

    Registry publication is consulted first so identical artifacts are never
    rebuilt. A missing registration falls back to the established
    mapped-entry owner — the encoded CALL target is itself the proven entry —
    exactly like ``resolve_callee_segment_contract_8616``. The import is
    guarded by a project-scoped in-flight marker and depth counter so cyclic
    or deeply nested call chains refuse instead of recursing without bound.
    The fallback may derive a source-bound entry-frame premise for the
    callee head — the decoded near-CALL row retained in the project's
    source-authenticated index that matches ``callsite``, the edge
    actually being resolved — so the mapped-entry proof can bind a proven
    near-return continuation. An artifact derived under that premise
    stays conditional: it keeps its pending markers, is consumed only
    under the authenticated chain-bound entry for that exact edge, and is
    never published, so no unrelated entry can inherit it.
    """
    boundary: object
    resolution = registered_function_ir_artifact_8616(project, callee_addr)
    if resolution.verdict is FunctionIRArtifactVerdict8616.PROVEN:
        if resolution.artifact is None:
            return None
        boundary = _exact_boundary_for_8616(project, callee_addr)
        if boundary is None:
            return None
        return resolution.artifact, boundary
    if resolution.failure is not FunctionIRArtifactFailure8616.NOT_REGISTERED:
        return None
    surface = cast(_CalleeImportSurface8616, project)
    imports = _callee_imports_in_flight_8616(project)
    depth = _callee_import_depth_8616(project)
    if callee_addr in imports or depth >= _ENTRY_DOMAIN_CALLEE_MAX_DEPTH_8616:
        return None
    return _import_unregistered_callee_8616(
        project, callee_addr, surface, imports, depth, callsite
    )


@cython.ccall
def _near_return_pending_boundary_8616(
    boundary: ExactFunctionRangeBoundary8616,
) -> cython.bint:
    """Recognize the premise-bound conditional callee boundary.

    The boundary must retain the source-bound frame premise and at least
    one proven continuation block; this half of the conditional contract
    is decidable before any artifact exists, so it also selects the raw
    census importer. Anything less is not conditional continuation
    evidence and routes as an ordinary body.
    """
    continuations: object
    continuations = boundary.near_return_continuations
    return (
        continuations is not None
        and type(continuations.premise) is NearCallFramePremise8616
        and bool(continuations.proven_block_addrs)
    )


def _near_return_pending_8616(
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
) -> cython.bint:
    """Recognize the premise-derived conditional callee surface.

    The boundary must satisfy ``_near_return_pending_boundary_8616`` and
    the raw artifact must carry the typed pending marker on a block —
    the surface audit in the scoped view owner re-checks every marker's
    placement. Anything less is not conditional continuation evidence
    and routes as an ordinary body.
    """
    return _near_return_pending_boundary_8616(boundary) and any(
        operator.eq(refusal.kind, NEAR_RETURN_CONTINUATION_PENDING_KIND_8616)
        for block in iter(artifact.blocks)
        for refusal in iter(block.refusals)
    )


class _TransportedInsnWrapper8616(Protocol):
    """Wrapper surface exposing the raw decoded instruction object."""

    insn: object


class _TransportedInsn8616(Protocol):
    """Decoded instruction fields the edge-transport relation consumes."""

    address: cython.longlong
    size: cython.longlong
    bytes: object


@cython.ccall
def _decoded_instruction_evidence_8616(
    instruction: object,
) -> object:
    """Return ``(address, size, bytes)`` for one decoded instruction.

    The retained row's instruction may be the immutable
    ``DirectCapstoneInstruction8616`` view or a raw decoder object; the
    wrapper is unwrapped exactly like the premise owner's width check.
    ``None`` whenever the row's instruction carries no decoded
    address/extent/byte evidence — malformed or detail-less instructions
    can never authenticate a transported edge.
    """
    wrapper = cast(_TransportedInsnWrapper8616, instruction)
    try:
        try:
            insn = cast(_TransportedInsn8616, wrapper.insn)
        except AttributeError:
            insn = cast(_TransportedInsn8616, instruction)
        address = insn.address
        size = insn.size
        payload = bytes(insn.bytes)
    except (AttributeError, TypeError):
        return None
    except CsError as error:
        # Detail-disabled Capstone objects signal missing evidence this
        # way, including during wrapper inspection. Other decoder errors
        # stay loud.
        if operator.ne(error.errno, CS_ERR_DETAIL):
            raise
        return None
    if (
        type(address) is not int
        or type(size) is not int
        or size <= 0
        or operator.ne(len(payload), size)
    ):
        return None
    return address, size, payload


@cython.ccall
def _transported_edge_bound_8616(
    project: object,
    retained: DecodedDirectCallsite8616,
    transported: DecodedDirectCallsite8616,
) -> cython.bint:
    """Authenticate the transported row's instruction against the source row.

    Distinct row objects are legitimate — the caller's boundary index and
    the project source index retain separate instances — so object
    identity cannot be the relation. But coordinate agreement alone is
    not evidence: the instruction the transported row actually decoded
    must agree with the retained source row on address, extent, and exact
    native bytes, and the retained row's bytes must equal the bytes
    mapped at that coordinate under the same project. A ``66 E8`` dword
    push, a near ``E9`` jump, a fabricated extent, or an undecoded
    instruction borrows another instruction's coordinates and refuses.
    """
    native: object
    retained_evidence: object
    transported_evidence: object
    if not (
        isinstance(retained.instructions, tuple)
        and isinstance(transported.instructions, tuple)
        and type(retained.instruction_index) is int
        and type(transported.instruction_index) is int
        and 0 <= retained.instruction_index < len(retained.instructions)
        and 0 <= transported.instruction_index < len(transported.instructions)
    ):
        return False
    retained_evidence = _decoded_instruction_evidence_8616(
        retained.instructions[retained.instruction_index]
    )
    transported_evidence = _decoded_instruction_evidence_8616(
        transported.instructions[transported.instruction_index]
    )
    if retained_evidence is None or transported_evidence is None:
        return False
    if operator.ne(retained_evidence, transported_evidence):
        return False
    address, size, payload = retained_evidence
    native = _mapped_bytes_8616(project, address, size)
    return native is not None and operator.eq(native, payload)


def _near_return_frame_premise_8616(
    project: object,
    callee_addr: cython.longlong,
    callsite: DecodedDirectCallsite8616 | None = None,
) -> NearCallFramePremise8616 | None:
    """Bind the entry-frame premise to the resolved edge's decoded row.

    Only the project source-authenticated callsite index can bind a
    premise: its rows are the identical objects every chained entry
    retains, so the premise's callsite stays authenticatable by object
    identity. ``callsite`` is the independently authenticated decoded row
    for the exact edge being resolved — supplied by the callsite-driven
    resolution path — and the source-authenticated row must agree with it
    on callsite address, caller head, and decoded target so the premise
    names the actual transporting edge, never an address look-alike. A
    context-free request (``callsite=None``) keeps the stricter
    head-unique contract: only a head with exactly one decoded near-CALL
    row is unambiguous. An absent, ambiguous, foreign, far, or
    coordinate-mismatched edge leaves the boundary premise-less, the
    continuation unproven, and the import refused — a premise naming an
    edge other than the actual transporting one is worse than none.

    When the project-wide source is absent — the bounded caller inventory
    refused before producing one — the intake-retained local frame
    evidence is consulted instead. It covers only caller surfaces the
    refused traversal actually closed, so its rows prove the conditional
    near-CALL frame ("if this exact near-CALL executes, the callee entry
    top slot holds its return word") and nothing more: it is never a
    boot-to-caller reachability or complete-chain authority. Rows whose
    recorded caller head lies outside the proved closed census are
    filtered out rather than trusted.
    """
    census_heads: object
    local: object
    source: object
    source = _real16_invocation_source_8616(project)
    index: DecodedDirectCallsiteIndex8616 | None
    census_heads = None
    if source is None:
        local = local_call_frame_evidence_8616(project)
        if local is None:
            return None
        index = local.callsite_index
        census_heads = frozenset(local.boundary_heads)
    else:
        index = source.callsite_index
    if type(index) is not DecodedDirectCallsiteIndex8616:
        return None
    rows = index.for_target(callee_addr)
    if census_heads is not None:
        rows = tuple(
            row for row in iter(rows) if row.caller_start in census_heads
        )
    if callsite is not None:
        if (
            type(callsite) is not DecodedDirectCallsite8616
            or callsite.is_far
            or type(callsite.callsite_addr) is not int
            or type(callsite.caller_start) is not int
            or operator.ne(callsite.target_addr, callee_addr)
        ):
            return None
        rows = tuple(
            row
            for row in iter(rows)
            if not row.is_far
            and operator.eq(row.callsite_addr, callsite.callsite_addr)
            and operator.eq(row.caller_start, callsite.caller_start)
            and operator.eq(row.target_addr, callsite.target_addr)
        )
        if len(rows) != 1:
            return None
        if not _transported_edge_bound_8616(project, rows[0], callsite):
            return None
        return prove_near_call_frame_premise_8616(rows[0], index, callee_addr)
    if len(rows) != 1:
        return None
    return prove_near_call_frame_premise_8616(rows[0], index, callee_addr)


@cython.ccall
def _import_unregistered_callee_8616(
    project: object,
    callee_addr: cython.longlong,
    surface: _CalleeImportSurface8616,
    imports: object,
    depth: cython.longlong,
    callsite: DecodedDirectCallsite8616 | None = None,
) -> object:
    """Import one unregistered callee under the source-bound premise.

    This resolution is reachable only through an encoded near-CALL
    callsite window, so the callee's entry top slot is that call's
    return word — but the premise is derived only from the project's
    source-authenticated callsite index, never asserted from the
    resolution path itself. When the resolution is callsite-driven,
    ``callsite`` carries the independently authenticated decoded row for
    the exact edge being resolved so a callee shared by several callers
    binds the row that actually transported this resolution. A missing
    or ambiguous edge leaves the boundary premise-less, the continuation
    unproven, and the import refused; every other unresolved path —
    backward error tails included — still refuses. A premise-derived
    artifact carries its pending markers verbatim: it is valid only
    inside the authenticated invocation context for that exact edge, so
    it is returned conditional and never published into the universal
    registry.
    """
    artifact: object
    boundary: object
    raw: object
    boundary = mapped_entry_function_boundary_8616(
        project,
        callee_addr,
        premise=_near_return_frame_premise_8616(project, callee_addr, callsite),
    )
    if boundary is None or operator.ne(boundary.addr, callee_addr):
        return None
    # Defer the importer until resolution time: vex_import binds this module
    # through the entry-domain proof before its own body finishes loading.
    from .vex_import import build_x86_16_ir_function_artifact

    imports.add(callee_addr)
    surface._inertia_entry_domain_callee_import_depth_8616 = depth + 1
    try:
        if _near_return_pending_boundary_8616(boundary):
            # A premise-bound boundary can never publish its raw
            # pre-discharge artifact, so the ordinary importer's
            # unconditional call/entry discharge is always a dead end
            # here. Collect the identical raw surface through the
            # guarded native census import instead; it only carries the
            # pre-discharge rows — the callee is still proved solely by
            # the scoped closure that consumes its pending markers.
            from .real16_invocation_domain import (
                real16_native_census_import_8616,
            )

            raw = real16_native_census_import_8616(project, boundary)
        else:
            raw = build_x86_16_ir_function_artifact(project, boundary)
    finally:
        imports.discard(callee_addr)
        surface._inertia_entry_domain_callee_import_depth_8616 = depth
    if raw is None:
        return None
    if _near_return_pending_8616(raw, boundary):
        if type(raw) is not IRFunctionArtifact:
            return None
        return raw, boundary
    if raw.refusals:
        return None
    artifact = publish_function_ir_artifact_8616(project, raw).artifact
    if (
        artifact is None
        or type(artifact) is not IRFunctionArtifact
        or artifact.refusals
    ):
        return None
    return artifact, boundary


@cython.ccall
def _callee_resolution_guard_failure_8616(
    project: object,
    resolution: _CalleeResolution8616,
    callee_addr: cython.longlong,
) -> EntryDomainCallPreservationFailure8616 | None:
    """Preserve cycle-first and depth short-circuit guards before retained reuse."""
    if callee_addr in resolution.in_flight:
        return EntryDomainCallPreservationFailure8616.DEPENDENCY_UNPROVEN
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return EntryDomainCallPreservationFailure8616.BUDGET_EXHAUSTED
    if (
        len(resolution.in_flight) >= _ENTRY_DOMAIN_CALLEE_MAX_DEPTH_8616
        or _callee_import_depth_8616(project) >= _ENTRY_DOMAIN_CALLEE_MAX_DEPTH_8616
    ):
        return EntryDomainCallPreservationFailure8616.BUDGET_EXHAUSTED
    return None


@cython.ccall
def _closure_scope_bound_8616(
    project: object, callee_addr: cython.longlong, scope: object,
) -> object:
    """Select the exact scoped surface; authenticate coverage-bound entries here.

    ``None`` means either a universal request (``scope is None``) or a
    refused scope — callers branch on ``invocation_scope is None`` first,
    so a scoped request returning ``None`` here refuses rather than using
    the publishing resolver. Coverage-bound entries authenticate here because
    their route uses universal coverage. Coverage-free entries only select
    their retained surface: the scoped route's canonical view authenticates
    the current entry before producing coverage, and retained hits separately
    reauthenticate through ``_retained_closure_bound_8616``. Selection itself
    grants no proof and must never bypass either consuming gate.
    A coverage-bound entry names its registered coverage pair, while a
    declared entry names its retained artifact/boundary directly.
    An in-flight chained or enclosed entry consumes the retained
    link's callee pair — never a re-derived look-alike and never the
    enclosing census surface.
    """
    coverage: object
    if scope is None:
        return None
    from .real16_invocation_domain import (
        DeclaredFunctionEntryLink8616,
        Real16CallChainLink8616,
        Real16EnclosedEntryLink8616,
        Real16InvocationDomain8616,
        same_real16_entry_scope_8616,
    )

    if (
        type(scope) is not Real16InvocationDomain8616
        or scope.project is not project
    ):
        return None
    if scope.coverage is not None and not same_real16_entry_scope_8616(scope, scope):
        return None
    coverage = scope.coverage
    artifact: object
    boundary: object
    if coverage is not None:
        if type(coverage) is not IRBoundaryCoverageResult8616:
            return None
        artifact = coverage.artifact
        boundary = coverage.boundary
    else:
        chain = scope.chain
        if type(chain) is DeclaredFunctionEntryLink8616:
            artifact = chain.artifact
            boundary = chain.boundary
        elif isinstance(chain, (Real16CallChainLink8616, Real16EnclosedEntryLink8616)):
            artifact = chain.callee_artifact
            boundary = chain.callee_boundary
        else:
            return None
    if (
        type(artifact) is not IRFunctionArtifact
        or type(boundary) is not ExactFunctionRangeBoundary8616
    ):
        return None
    selected_artifact: IRFunctionArtifact = artifact
    selected_boundary: ExactFunctionRangeBoundary8616 = boundary
    if (
        operator.ne(selected_artifact.function_addr, callee_addr)
        or operator.ne(selected_boundary.addr, callee_addr)
        or selected_boundary.project is not project
    ):
        return None
    return selected_artifact, selected_boundary


_CANONICAL_SEGMENT_CLOSURE_PRODUCER_8616: Callable[
    [IRBoundaryCoverageResult8616, SegmentStateArtifact], SegmentEffectClosureResult8616
] = prove_segment_effect_closure_8616


def _fresh_universal_closure_verdict_8616(
    closure: SegmentEffectClosureResult8616,
    artifact: IRFunctionArtifact | None = None,
) -> cython.bint:
    """Consume one just-observed universal closure verdict without a second replay.

    Only the exact fresh producer surface is shortcut: the canonical
    module-global factory must still be installed, the result must be the
    typed closure over a universal ``SegmentStateArtifact`` bound to the
    resolution's identical artifact, and the producer's own sealed
    accounting must hold. Universal state owes no consuming-entry
    authentication, so ``complete_for(None)`` adds only a re-derivation of
    evidence this synchronous resolution just observed — no callback or
    mutation can intervene between the stored verdict and this read.
    Replaced producers, foreign types and scoped state fall back to full
    revalidation. These guards do not authenticate arbitrary externally supplied
    closures: callers must preserve the synchronous producer or resolver window.
    Retained pool reads and scoped consumption still revalidate their evidence.
    """
    if (
        prove_segment_effect_closure_8616 is not _CANONICAL_SEGMENT_CLOSURE_PRODUCER_8616
        or type(closure) is not SegmentEffectClosureResult8616
        or type(closure.state) is not SegmentStateArtifact
        or type(closure.coverage) is not IRBoundaryCoverageResult8616
    ):
        return cast(bool, closure.complete_for(None))
    if (
        closure.state.invocation_scope is not None
        or (artifact is not None and closure.coverage.artifact is not artifact)
    ):
        return cast(bool, closure.complete_for(None))
    counts = (
        closure.raw_fact_count,
        closure.normalized_fact_count,
        closure.classified_fact_count,
        closure.materialized_count,
        closure.failure_count,
    )
    return (
        closure.failure is None
        and counts == (1, 1, 1, 1, 0)
        and all(type(count) is int for count in iter(counts))
    )


@cython.ccall
def _retain_callee_closure_8616(
    resolution: _CalleeResolution8616,
    callee_addr: cython.longlong,
    artifact: IRFunctionArtifact,
    proofs: object,
    closure: SegmentEffectClosureResult8616,
    scope: object,
) -> None:
    """Keep conditional closures and dependencies out of universal reuse pools."""
    if scope is not None:
        if not closure.complete_for(scope):
            return
    elif not _fresh_universal_closure_verdict_8616(closure, artifact):
        return
    if scope is not None:
        resolution.scoped_closures[(callee_addr, id(scope))] = closure
        return
    if proofs:
        resolution.retained[callee_addr] = (artifact, proofs)
    resolution.retained_closures[callee_addr] = closure


@cython.ccall
def _indirect_callee_view_8616(
    project: object,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    scope: Real16InvocationDomain8616,
) -> ScopedIndirectTargetView8616 | None:
    """Rediscover a pending indirect edge under its exact authenticated caller.

    Boundary edges are decoding assumptions, not control evidence. Only the
    native prefix theorem and the retained raw-bundle owner may supply the
    conditional view; its consumer still reauthenticates the entire projection.
    """
    bundle: object
    discovery: object
    from .invocation_indirect_target import discover_invocation_indirect_target_8616
    from .real16_invocation_domain import Real16CallChainLink8616
    from .scoped_indirect_target_view import prove_scoped_indirect_target_view_8616
    from .vex_import import raw_x86_16_import_bundle_for_artifact_8616

    chain = scope.chain
    if type(chain) is not Real16CallChainLink8616 or scope.project is not project:
        return None
    # Reuse only the candidate. The view below still authenticates the seed,
    # native bytes, terminal evidence and projection under the current scope.
    from .invocation_indirect_target import InvocationIndirectTarget8616

    discovery = None
    with segment_call_dependency_traversal_scope_8616() as traversal:
        candidate = traversal.spill_candidates.get((id(chain.parent), id(chain.callsite)))
        if (type(candidate) is InvocationIndirectTarget8616 and candidate.return_spill is not None
                and candidate.invocation is chain.parent and candidate.decoded_call is chain.callsite
                and candidate.instruction_addr == scope.callsite_addr):
            discovery = candidate
    if discovery is None:
        discovery = discover_invocation_indirect_target_8616(chain.parent, chain.callsite)
    if discovery is None:
        return None
    bundle = raw_x86_16_import_bundle_for_artifact_8616(project, boundary, artifact)
    if bundle is None or bundle.artifact is not artifact:
        return None
    return prove_scoped_indirect_target_view_8616(
        project, artifact, boundary, discovery, scope, bundle.terminal_evidence,
    )


def _return_site_coverage_8616(
    project: object, artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616, scope: Real16InvocationDomain8616,
) -> IRBoundaryCoverageResult8616 | None:
    """Consume a return-site projection only for the exact RET in this scope."""
    from .scoped_return_reachability import ScopedNativeReturnView8616

    if any(
        row.addr == scope.callsite_addr and row.op == "RET"
        for block in artifact.blocks for row in block.instrs
    ):
        candidate = ScopedNativeReturnView8616.from_return_domain(artifact, boundary, scope)
        from .ir_boundary_cfg import consume_scoped_ir_boundary_projection_8616

        consumed = consume_scoped_ir_boundary_projection_8616(project, boundary, artifact, candidate, scope)
        if consumed.coverage.failure is None and consumed.projection is not None:
            return consumed.coverage
    return None


def _closed_callee_coverage_8616(
    project: object, artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616, scope: Real16InvocationDomain8616,
) -> IRBoundaryCoverageResult8616 | None:
    """Keep registered bodies universal and private census artifacts scope-bound."""
    if not scope.complete:
        return None
    universal = prove_ir_boundary_coverage_8616(project, boundary, artifact)
    if universal.failure is not IRBoundaryCoverageFailure8616.IR_NOT_PROJECT_OWNED:
        return universal

    # The private body has no outstanding jumps. Rebind its exact rows to the
    # consuming entry without recursively collecting its own callbacks.
    from .ir_boundary_cfg import consume_scoped_ir_boundary_projection_8616
    from .vex_import import (
        prove_scoped_x86_16_ir_function_view_8616,
        raw_x86_16_import_bundle_for_artifact_8616,
    )

    bundle = raw_x86_16_import_bundle_for_artifact_8616(project, boundary, artifact)
    if bundle is None or bundle.artifact is not artifact:
        return None
    view = prove_scoped_x86_16_ir_function_view_8616(
        project, bundle, boundary, invocation_scope=scope, call_preservations=(),
    )
    consumed = consume_scoped_ir_boundary_projection_8616(
        project, boundary, artifact, view, scope,
    )
    return consumed.coverage if consumed.coverage.failure is None and consumed.projection is not None else None


def _scoped_callee_coverage_8616(
    project: object,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    scope: Real16InvocationDomain8616,
) -> IRBoundaryCoverageResult8616 | None:
    """Build scoped boundary coverage over the authenticated raw surface.

    The scope-authenticated ``artifact`` is re-bound through the frozen
    importer's raw-bundle owner — a fresh native re-derivation that
    authenticates the held object and never substitutes a new identity —
    then the scoped view is constructed under the independently supplied
    consuming entry, never inferred from the proof's own recorded scope.
    Nothing here registers, publishes, or rebuilds the pending body; any
    leg that cannot reauthenticate returns ``None`` so the caller keeps
    its typed refusal instead of importing a look-alike.
    """
    bundle: object
    indirect_view: object
    reachable: object
    from .scoped_control_obligations import (
        mixed_pending_obligations_8616,
    )
    from .vex_import import (
        prove_scoped_control_obligations_view_8616,
        prove_scoped_x86_16_ir_function_view_8616,
        raw_x86_16_import_bundle_for_artifact_8616,
    )

    returned = _return_site_coverage_8616(project, artifact, boundary, scope)
    if returned is not None:
        return returned
    if not artifact.refusals and not any(block.refusals for block in iter(artifact.blocks)):
        return _closed_callee_coverage_8616(project, artifact, boundary, scope)
    view: ScopedNearReturnContinuationView8616 | ScopedFunctionIRView8616 | ScopedIndirectTargetView8616
    if boundary.conditional_edges:
        indirect_view = _indirect_callee_view_8616(project, artifact, boundary, scope)
        if indirect_view is None:
            return None
        view = indirect_view
    elif _near_return_pending_8616(artifact, boundary):
        from .scoped_return_reachability import prove_scoped_reachable_return_view_8616

        reachable = (
            prove_scoped_reachable_return_view_8616(project, artifact, boundary, invocation_scope=scope)
            if any(row.op == "CJMP" for block in iter(artifact.blocks) for row in iter(block.instrs))
            else None
        )
        if reachable is not None:
            from .ir_boundary_cfg import consume_scoped_ir_boundary_projection_8616

            consumed = consume_scoped_ir_boundary_projection_8616(
                project, boundary, artifact, reachable, scope,
            )
            return consumed.coverage if consumed.coverage.failure is None and consumed.projection is not None else None
        if mixed_pending_obligations_8616(artifact):
            # A premise-derived body carrying selector-window
            # obligations besides the continuation marker needs the
            # composed conditional view: the native bundle authenticates
            # the held artifact, the continuation evidence discharges
            # first, and the retained entry-jump owner proves the
            # selector obligations over the continuation-effective
            # surface under the same consuming entry.
            bundle = raw_x86_16_import_bundle_for_artifact_8616(
                project, boundary, artifact
            )
            if bundle is None or bundle.artifact is not artifact:
                return None
            view = prove_scoped_control_obligations_view_8616(
                project, bundle, boundary, invocation_scope=scope,
            )
        else:
            # A continuation-only premise-derived body discharges through
            # its own scoped view owner: the view authenticates the
            # source-bound frame premise against the consuming entry's
            # retained chain link — no import re-derivation or retained
            # application is involved.
            view = prove_scoped_near_return_continuation_view_8616(
                artifact, boundary, invocation_scope=scope,
            )
    else:
        bundle = raw_x86_16_import_bundle_for_artifact_8616(project, boundary, artifact)
        if bundle is None or bundle.artifact is not artifact:
            return None
        view = prove_scoped_x86_16_ir_function_view_8616(
            project, bundle, boundary, invocation_scope=scope,
        )
    from .ir_boundary_cfg import consume_scoped_ir_boundary_projection_8616

    consumed = consume_scoped_ir_boundary_projection_8616(
        project, boundary, artifact, view, scope,
    )
    return consumed.coverage if consumed.coverage.failure is None and consumed.projection is not None else None


def _callee_candidate_blocks_8616(
    coverage: IRBoundaryCoverageResult8616,
) -> object:
    """Select work using retained hints; the closure rechecks the actual call census.

    This is not admission. Coverage and the state solver authenticate the view
    before consuming any result; closure replay independently recomputes all
    live calls. A stale hint therefore cannot hide an unproved dependency.
    """
    view: object
    from .near_return_continuation_view import ScopedNearReturnContinuationView8616

    live = frozenset(block.addr for block in iter(coverage.artifact.blocks))
    view = coverage.scoped_view
    if (view is not None and type(view) is ScopedNearReturnContinuationView8616
            and view.reachability_domain is not None):
        return live.intersection(view.reachability_domain.path_block_addrs)
    from .scoped_return_reachability import ScopedNativeReturnView8616

    if type(view) is ScopedNativeReturnView8616:
        return live.intersection(view.invocation_scope.path_block_addrs)
    return live


@cython.ccall
def _callee_scope_current_8616(
    project: object, resolution: _CalleeResolution8616,
    scope: object,
) -> cython.bint:
    """Reauthenticate entry evidence after descendants, charging its existing deadline.

    Nested replay can exhaust or revoke the parent evidence. An invalid scope
    is a solver contract error, so the producer must refuse before submitting it.
    """
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return False
    from .real16_invocation_domain import same_real16_entry_scope_8616

    if scope is not None and not same_real16_entry_scope_8616(scope, scope):
        return False
    return not _resolution_deadline_expired_8616(project, resolution.deadline)


def _partition_callee_calls_8616(
    project: object, boundary: ExactFunctionRangeBoundary8616,
    index: DecodedDirectCallsiteIndex8616, decoded_by_addr: object,
    resolver: DirectCallTargetResolver8616, call_sites: list[int],
) -> tuple[dict[int, frozenset[str]], list[int]]:
    """Separate byte-proven segment-preserving probes from unresolved nested calls."""
    probe_retentions: dict[int, frozenset[str]] = {}
    nested_sites: list[int] = []
    for site in call_sites:
        entry_row = _decoded_entry_for_callsite_8616(
            index, boundary, decoded_by_addr, site, resolver,
        )
        if (entry_row is not None
                and _byte_proven_probe_target_8616(project, entry_row.target_addr)):
            probe_retentions[site] = frozenset(SEGMENT_REGISTERS)
        else:
            nested_sites.append(site)
    return probe_retentions, nested_sites


def _instruction_locations_8616(artifact: IRFunctionArtifact) -> dict[int, set[int]]:
    """Keep all containing blocks to reject ambiguous restore coordinates."""
    locations: dict[int, set[int]] = {}
    for block in artifact.blocks:
        for ins in block.instrs:
            if type(ins.addr) is int:
                locations.setdefault(ins.addr, set()).add(block.addr)
    return locations


def _callee_restore_sources_8616(
    artifact: IRFunctionArtifact, coverage: IRBoundaryCoverageResult8616,
) -> tuple[SegmentRestoreSource, ...]:
    """Consume source-bound Alias restores only over a closed native CFG.

    Scoped successor substitutions require a matching Alias surface. A
    saved SS word also needs protection from intervening non-SS stores.
    """
    from inertia.alias.saved_stack_store_window import unproved_cross_selector_store_on_restore_path_8616
    from inertia.alias.segment_stack_restore import build_x86_16_segment_stack_restore_artifact

    if coverage.artifact is not artifact or coverage.scoped_view is not None:
        return ()
    if not any(
        isinstance(ins.dst, IRValue) and ins.dst.space is MemSpace.REG and ins.dst.name in SEGMENT_REGISTERS
        for block in artifact.blocks for ins in block.instrs
    ):
        return ()
    if not coverage.complete:
        return ()
    evidence = build_x86_16_segment_stack_restore_artifact(artifact)
    if not evidence.restore_sources or not evidence.is_bound_to(artifact):
        return ()
    locations = _instruction_locations_8616(artifact)
    accepted: list[SegmentRestoreSource] = []
    for source in evidence.restore_sources:
        saves = locations.get(source.saved_instruction_addr)
        if source.source_artifact is not artifact or not saves or len(saves) != 1:
            continue
        if locations.get(source.restore_instruction_addr) != {source.block_addr}:
            continue
        if not unproved_cross_selector_store_on_restore_path_8616(
            artifact, (next(iter(saves)), source.saved_instruction_addr),
            (source.block_addr, source.restore_instruction_addr),
        ):
            accepted.append(source)
    return tuple(accepted)


@cython.ccall
def _callee_effect_closure_8616(
    project: object,
    callee_addr: cython.longlong,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    coverage: IRBoundaryCoverageResult8616,
    resolution: _CalleeResolution8616,
    invocation_scope: Real16InvocationDomain8616 | None,
) -> tuple[
    SegmentEffectClosureResult8616 | None,
    tuple[SegmentCallPreservationResult8616, ...],
]:

    """Assemble nested callsite proofs, state, and the effect closure.

    Shared tail of the universal and scoped resolution routes: the
    coverage verdict gates nested proofing under ``complete_for(scope)``
    so a conditional surface is proofed only under its authenticated
    consuming entry, the common scope flows unchanged into every nested
    CALL proof, and the retained view rides the state as conditional
    evidence — never a published artifact.

    A nested CALL whose decoded target is a byte-proven stack-probe helper
    is classified by its template identity instead of a nested closure
    proof: the probe template writes no segment register, so its callsite
    carries the full segment-retention certificate and the nested-proof
    loop (which cannot close a ``jmp cx`` tail) skips it.
    """
    proof: object
    site: object
    if _resolution_deadline_expired_8616(project, resolution.deadline):
        return None, ()
    candidate_blocks = _callee_candidate_blocks_8616(coverage)
    call_sites = sorted({
        instruction.addr
        for block in iter(artifact.blocks)
        if block.addr in candidate_blocks
        for instruction in iter(block.instrs)
        if instruction.op == "CALL" and type(instruction.addr) is int
    })
    probe_retentions: dict[int, frozenset[str]] = {}
    nested_proofs: list[SegmentCallPreservationResult8616] = []
    from .scoped_return_reachability import authenticated_return_call_segments_8616

    return_effects = authenticated_return_call_segments_8616(artifact, invocation_scope, coverage.scoped_view)
    call_sites = [site for site in call_sites if site not in return_effects]
    if call_sites and coverage.complete_for(invocation_scope):
        index = decoded_callsite_index_for_boundary_8616(
            project, boundary, direct_target_resolver=resolution.resolver,
        ).index
        decoded_by_addr = _decoded_instruction_map_8616(boundary)
        if _resolution_deadline_expired_8616(project, resolution.deadline):
            return None, ()
        probe_retentions, nested_sites = _partition_callee_calls_8616(
            project, boundary, index, decoded_by_addr, resolution.resolver, call_sites,
        )
        prior_in_flight = resolution.in_flight
        resolution.in_flight = prior_in_flight | {callee_addr}
        try:
            for site in nested_sites:
                if _resolution_deadline_expired_8616(project, resolution.deadline):
                    return None, tuple(nested_proofs)
                proof = _nested_callsite_proof_8616(
                    project, coverage, boundary, index, decoded_by_addr, site, resolution, invocation_scope, tuple(nested_proofs),
                )
                if _resolution_deadline_expired_8616(project, resolution.deadline):
                    return None, tuple(nested_proofs)
                if proof is not None:
                    nested_proofs.append(proof)
        finally:
            resolution.in_flight = prior_in_flight
    if not _callee_scope_current_8616(project, resolution, invocation_scope):
        return None, tuple(nested_proofs)
    state = build_x86_16_segment_state_artifact(
        artifact,
        restore_sources=_callee_restore_sources_8616(artifact, coverage),
        call_preservations=tuple(nested_proofs),
        invocation_scope=invocation_scope,
        scoped_view=coverage.scoped_view,
        probe_call_retentions=probe_retentions,
    )
    return prove_segment_effect_closure_8616(coverage, state), tuple(nested_proofs)


@cython.ccall
def _callee_closure_8616(
    project: object,
    callee_addr: cython.longlong,
    resolution: _CalleeResolution8616,
    invocation_scope: Real16InvocationDomain8616 | None = None,
    callsite: DecodedDirectCallsite8616 | None = None,
) -> tuple[SegmentEffectClosureResult8616 | None, EntryDomainCallPreservationFailure8616 | None]:
    """Share the existing bounded traversal across one callee construction.

    Coverage, state and effect closure consult the same parent/domain facts.
    The callsite's final preservation check runs after this transaction ends
    and independently revalidates the completed candidate. No positive result
    persists past the existing traversal lifetime and no budget is reset.
    """
    with segment_call_dependency_traversal_scope_8616():
        return _build_callee_closure_8616(project, callee_addr, resolution, invocation_scope, callsite)


def _trace_callee_resolution_8616(callee_addr: int, detail: str) -> None:
    """Trace closure reuse or the first failed obligation when timings are enabled."""
    if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
        import sys

        print(f"[closure-dbg] callee={callee_addr:#x} {detail}", file=sys.stderr, flush=True)


@cython.ccall
def _build_callee_closure_8616(
    project: object,
    callee_addr: cython.longlong,
    resolution: _CalleeResolution8616,
    invocation_scope: Real16InvocationDomain8616 | None = None,
    callsite: DecodedDirectCallsite8616 | None = None,
) -> tuple[
    SegmentEffectClosureResult8616 | None,
    EntryDomainCallPreservationFailure8616 | None,
]:
    """Resolve a callee's complete segment-effect closure or its refusal.

    Only the exact artifact and its proven frontend boundary supply the
    coverage certificate; a missing artifact or foreign project reports
    ``CALLEE_UNRESOLVED``, a cyclic revisit reports ``DEPENDENCY_UNPROVEN``,
    and a depth or aggregate-budget overflow reports ``BUDGET_EXHAUSTED`` so
    the callsite stays refused rather than guessed. A non-leaf callee is
    admitted only when every nested callsite produced a complete bound
    ``SegmentCallPreservationResult8616``; the state's supplied-proof surface
    records exactly those proofs for later census revalidation.

    A universal request keeps the established registry/publishing route
    unchanged; ``callsite`` is the independently authenticated decoded
    row for the exact edge being resolved when the request is
    callsite-driven, transported only into the premise-bound import. A
    scoped request must authenticate the consuming entry through its route
    before admitting the selected surface: a coverage-bound entry keeps the registry
    route and binds the identical registered artifact, while a
    chain-bound entry owns an in-flight raw surface that is resolved only
    through the frozen scoped owners — raw bundle, scoped view, scoped
    coverage — and never through the publishing importer. Conditional
    results live only in the scope-keyed pool.
    """
    closure: object
    guard_failure: object
    retained: object
    route: object
    surface: object
    guard_failure = _callee_resolution_guard_failure_8616(project, resolution, callee_addr)
    if guard_failure is not None:
        _trace_callee_resolution_8616(callee_addr, f"guard={guard_failure}")
        return None, guard_failure
    surface = _closure_scope_bound_8616(project, callee_addr, invocation_scope)
    if invocation_scope is not None and surface is None:
        _trace_callee_resolution_8616(callee_addr, "scope_unbound")
        return None, EntryDomainCallPreservationFailure8616.CALLEE_INCOMPLETE
    retained = (resolution.retained_closures.get(callee_addr) if invocation_scope is None
                else resolution.scoped_closures.get((callee_addr, id(invocation_scope))))
    if retained is not None and _retained_closure_bound_8616(
        project, callee_addr, retained, invocation_scope, surface
    ):
        # The identical registered callee's complete closure already
        # resolved once in this session: reuse performs no resolution, so
        # it neither spends ``remaining`` nor weakens the cap.
        _trace_callee_resolution_8616(callee_addr, "retained-REUSE")
        return retained, None
    if resolution.remaining <= 0:
        _trace_callee_resolution_8616(callee_addr, f"BUDGET remaining={resolution.remaining}")
        return None, EntryDomainCallPreservationFailure8616.BUDGET_EXHAUSTED
    resolution.remaining -= 1
    prior_in_flight = resolution.in_flight
    if invocation_scope is not None and invocation_scope.coverage is None:
        # A scoped body remains under construction through state/closure
        # validation, not just through discovery of its effective CFG.
        resolution.in_flight = prior_in_flight | {callee_addr}
    try:
        route, route_failure = _callee_route_8616(
            project, callee_addr, surface, invocation_scope, resolution,
            callsite,
        )
        if route is None:
            _trace_callee_resolution_8616(callee_addr, f"route_failure={route_failure}")
            return None, route_failure
        if _resolution_deadline_expired_8616(project, resolution.deadline):
            return None, EntryDomainCallPreservationFailure8616.BUDGET_EXHAUSTED
        artifact, boundary, coverage = route
        closure, nested_proofs = _callee_effect_closure_8616(
            project, callee_addr, artifact, boundary, coverage, resolution, invocation_scope,
        )
        if _resolution_deadline_expired_8616(project, resolution.deadline):
            return None, EntryDomainCallPreservationFailure8616.BUDGET_EXHAUSTED
        if closure is None:
            _trace_callee_resolution_8616(callee_addr, "effect_closure=None")
            return None, EntryDomainCallPreservationFailure8616.CALLEE_INCOMPLETE
    finally:
        resolution.in_flight = prior_in_flight
    _retain_callee_closure_8616(
        resolution, callee_addr, artifact, nested_proofs, closure, invocation_scope,
    )
    return closure, None


@cython.ccall
def _callee_route_8616(
    project: object,
    callee_addr: cython.longlong,
    surface: object,
    invocation_scope: object,
    resolution: _CalleeResolution8616,
    callsite: DecodedDirectCallsite8616 | None = None,
) -> tuple[
    tuple[
        IRFunctionArtifact,
        ExactFunctionRangeBoundary8616,
        IRBoundaryCoverageResult8616,
    ]
    | None,
    EntryDomainCallPreservationFailure8616 | None,
]:
    """Resolve the callee's artifact, boundary and coverage for the route.

    A universal request keeps the established registry/publishing route
    unchanged; when it is callsite-driven, ``callsite`` carries the
    independently authenticated decoded row for the exact edge being
    resolved into the premise-bound import. A coverage-bound entry stays
    on that route but binds the identical registered artifact its
    coverage censused. A chain-bound entry owns an in-flight pending
    body: the head is held in-flight for the whole scoped resolution so
    a bootstrap cycle through the view's own record collection refuses
    instead of deriving authority from the closure being built, and
    coverage comes only from the frozen scoped owners — never the
    publishing importer.
    """
    coverage: object
    resolved: object
    if surface is None:
        resolved = _callee_artifact_and_boundary_8616(
            project, callee_addr, callsite
        )
        if resolved is None:
            return None, EntryDomainCallPreservationFailure8616.CALLEE_UNRESOLVED
        artifact, boundary = resolved
        if _near_return_pending_8616(artifact, boundary):
            # A premise-derived body is conditional evidence: only a
            # chain-bound entry authenticating the exact decoded edge may
            # close it. The universal coverage route must never see it —
            # refused coverage cannot launder pending markers.
            return None, EntryDomainCallPreservationFailure8616.CALLEE_INCOMPLETE
        return (
            artifact,
            boundary,
            prove_ir_boundary_coverage_8616(project, boundary, artifact),
        ), None
    if invocation_scope is None:
        # A non-``None`` surface is minted only for a scoped request; keep
        # the refusal closed rather than resolving without its entry.
        return None, EntryDomainCallPreservationFailure8616.CALLEE_INCOMPLETE
    if invocation_scope.coverage is not None:
        resolved = _callee_artifact_and_boundary_8616(
            project, callee_addr, callsite
        )
        if resolved is None:
            return None, EntryDomainCallPreservationFailure8616.CALLEE_UNRESOLVED
        artifact, boundary = resolved
        if artifact is not surface[0] or _near_return_pending_8616(
            artifact, boundary
        ):
            return None, EntryDomainCallPreservationFailure8616.CALLEE_INCOMPLETE
        return (
            artifact,
            boundary,
            prove_ir_boundary_coverage_8616(project, boundary, artifact),
        ), None
    artifact, boundary = surface
    prior_in_flight = resolution.in_flight
    resolution.in_flight = prior_in_flight | {callee_addr}
    try:
        coverage = _scoped_callee_coverage_8616(
            project, artifact, boundary, invocation_scope,
        )
        if coverage is None:
            return None, EntryDomainCallPreservationFailure8616.CALLEE_INCOMPLETE
        return (artifact, boundary, coverage), None
    finally:
        resolution.in_flight = prior_in_flight


@cython.ccall
def _bind_direct_call_target_8616(
    project: object,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    block: IRBlock,
    instruction: IRInstr,
    callsite_addr: object,
    window: object,
    entry_call_preservations: object,
    collection_phase: _CallCollectionPhase8616,
    *, defer_declared_scope: cython.bint = False,
) -> object:
    """Bind one symbolic CALL target, reporting cooperative expiry separately.

    A bare ``SELECTOR_WINDOW_UNPROVED`` refusal is the only binding outcome a
    caller-domain premise can discharge. Under ``RECORD_POOL`` that premise
    leg is deferred: the caller's record pool is still being assembled, so
    the premise census has no pool to consume and the collector's second
    pass retries this exact callsite with the assembled pool. The typed
    refused binding is returned unchanged — the same result the
    ``premise is None`` leg produces — so refusal bookkeeping and the
    retry's selector-window guard are unaffected.
    """
    premise: object
    source: object
    if window is None or callsite_addr is None:
        return None, False
    operand = instruction.args[0] if instruction.args else None
    if not isinstance(operand, IRValue) or operand.space is MemSpace.CONST:
        return None, False
    from inertia.semantics.direct_near_call_target_binding import (
        DirectNearCallCoordinates8616,
        DirectNearCallTargetBindingFailure8616,
        prove_direct_near_call_target_binding_at_coordinates_8616,
    )

    coordinates = DirectNearCallCoordinates8616(
        callsite_addr, window[0], window[1],
    )
    binding = prove_direct_near_call_target_binding_at_coordinates_8616(
        project,
        block=block,
        instruction=instruction,
        coordinates=coordinates,
    )
    if direct_evidence_deadline_expired_8616(project):
        return None, True
    if binding.failure is not DirectNearCallTargetBindingFailure8616.SELECTOR_WINDOW_UNPROVED:
        return binding, False
    if collection_phase is _CallCollectionPhase8616.RECORD_POOL:
        return binding, False
    if defer_declared_scope:
        source = _invocation_premise_source_8616(project)
        if source is not None and _function_entry_for_head_8616(source, artifact.function_addr) is not None:
            return binding, False
    premise = _caller_invocation_premise_8616(
        project,
        artifact,
        boundary,
        callsite_addr,
        entry_call_preservations,
    )
    if direct_evidence_deadline_expired_8616(project):
        return None, True
    if premise is None:
        # Entry CS alone does not prove CS survived the prefix. Retain the
        # refusal until an invocation or a scoped selector proof is available.
        return binding, False
    binding = prove_direct_near_call_target_binding_at_coordinates_8616(
        project,
        block=block,
        instruction=instruction,
        coordinates=coordinates,
        invocation=premise,
    )
    return (
        (None, True)
        if direct_evidence_deadline_expired_8616(project)
        else (binding, False)
    )


class _RawCalleeRoute8616(StrEnum):
    """Distinguish refusal-free native intake from authenticated scoped intake."""

    UNIVERSAL_BODY = "universal_body"
    SCOPED_BODY = "scoped_body"
    REFUSED = "refused"


@cython.ccall
def _scoped_callee_boundary_8616(
    project: object, callee_addr: cython.longlong, callsite: DecodedDirectCallsite8616,
    *, caller_scope: Real16InvocationDomain8616 | None = None, live_selector: int | None = None,
) -> ExactFunctionRangeBoundary8616 | None:
    """Keep explicit bounds, or decode a return under this exact native CALL.

    A popped return followed by an indirect jump may have no premise-free
    boundary. Use the existing frame proof, just as the ordinary importer
    does, without publishing its conditional body or overriding owned bounds.
    An independently authenticated caller prefix may also supply one indirect
    decoding assumption. A bounded CS dispatch can instead list each case
    under that selector. A live selector supplies only a decoding window.
    All forms retain the pending transfer for IR proof.
    """
    boundary: object
    discovery: object
    premise: object
    source: object
    boundary = _exact_boundary_for_8616(project, callee_addr)
    if boundary is not None:
        return boundary
    source = _invocation_premise_source_8616(project)
    if ((source is not None and _function_entry_for_head_8616(source, callee_addr) is not None)
            or registered_decoded_callsite_index_8616(project, callee_addr) is not None):
        return None
    premise = _near_return_frame_premise_8616(project, callee_addr, callsite)
    if premise is None:
        return None
    boundary = mapped_entry_function_boundary_8616(project, callee_addr, premise=premise)
    if boundary is not None or (caller_scope is None and live_selector is None):
        return boundary
    from .invocation_indirect_target import discover_invocation_indirect_target_8616

    discovery = None
    if caller_scope is not None:
        discovery = discover_invocation_indirect_target_8616(caller_scope, callsite)
    if discovery is None:
        from inertia.frontend.x86_16.frontend_switch_inventory import mapped_switch_edges_8616

        if caller_scope is not None:
            if (caller_scope.project is not project or caller_scope.callsite_addr != callsite.callsite_addr
                    or not caller_scope.complete):
                return None
            live_selector = dict(caller_scope.callsite_call_state).get("cs")
        edges = mapped_switch_edges_8616(project, callee_addr, live_selector)
        if not edges:
            return None
        return mapped_entry_function_boundary_8616(
            project, callee_addr, premise=premise, conditional_edges=edges,
        )
    edge = discovery.boundary_edge(premise)
    return mapped_entry_function_boundary_8616(
        project, callee_addr, premise=premise, conditional_edges=(edge,),
    )


def _chain_callee_surface_8616(
    project: object, artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616, callsite: DecodedDirectCallsite8616,
) -> object:
    """Keep pending bodies raw; use canonical registered IR for ordinary bodies.

    A conditional effect closure does not make a refusal-free decoded body
    conditional. Its ordinary coverage still requires the registry's identical
    artifact. Pending raw bodies must never take that publishing route.
    """
    if artifact.refusals or any(block.refusals for block in iter(artifact.blocks)):
        return artifact, boundary
    return _callee_artifact_and_boundary_8616(project, artifact.function_addr, callsite)


def _raw_callee_call_scope_8616(
    project: object,
    callee_addr: cython.longlong,
    callsite: DecodedDirectCallsite8616,
    caller_scope: Real16InvocationDomain8616,
    entry_binding: DirectNearCallTargetBinding8616,
    *,
    through_return: bool = False,
) -> tuple[_RawCalleeRoute8616, Real16InvocationDomain8616 | None]:
    """Transport a bound caller prefix into the identical raw callee entry.

    The source index authenticates this exact near-CALL row. The conditional
    callee remains pre-discharge native IR; its entry is a separately proved
    call-chain domain. A service-bearing dependency needs a census through
    the exact return to retain the service effects in the callee closure.
    """
    artifact: object
    boundary: object
    encoded: object
    parent_surface: object
    scope: object
    selected: object
    source: object
    from .real16_invocation_domain import (
        Real16CallChainLink8616,
        _retained_parent_census_surface_8616,
        prove_fresh_real16_chained_invocation_domain_8616,
        real16_native_census_import_8616,
    )

    source = _invocation_premise_source_8616(project)
    parent_surface = _retained_parent_census_surface_8616(caller_scope)
    encoded = callsite.encoded_near_coordinates()
    if source is None or parent_surface is None or encoded is None or operator.ne(encoded[1], callee_addr):
        return _RawCalleeRoute8616.REFUSED, None
    index = _caller_range_index_8616(project, source.callsite_index, parent_surface[1], callsite)
    rows = tuple(
        row for row in builtins.iter(index.for_target(callsite.target_addr))
        if operator.eq(row.caller_start, callsite.caller_start)
        and _transported_edge_bound_8616(project, row, callsite)
    )
    if len(rows) != 1 or operator.ne(caller_scope.callsite_addr, callsite.callsite_addr):
        return _RawCalleeRoute8616.REFUSED, None
    boundary = _scoped_callee_boundary_8616(
        project, callee_addr, rows[0], caller_scope=caller_scope,
    )
    if boundary is None or len(boundary.conditional_edges) > 1 or direct_evidence_deadline_expired_8616(project):
        return _RawCalleeRoute8616.REFUSED, None
    artifact = real16_native_census_import_8616(project, boundary)
    if artifact is None or direct_evidence_deadline_expired_8616(project):
        return _RawCalleeRoute8616.REFUSED, None
    if not any(block.refusals or any(row.op == "CALL" for row in iter(block.instrs)) for block in iter(artifact.blocks)):
        return _RawCalleeRoute8616.UNIVERSAL_BODY, None
    selected = _chain_callee_surface_8616(project, artifact, boundary, callsite)
    if selected is None:
        return _RawCalleeRoute8616.REFUSED, None
    artifact, boundary = selected
    stop_addr = callee_addr
    if through_return:
        returns = tuple(row.addr for block in artifact.blocks for row in block.instrs if row.op == "RET")
        if len(returns) != 1 or not isinstance(returns[0], int):
            return _RawCalleeRoute8616.REFUSED, None
        stop_addr = returns[0]
    link = Real16CallChainLink8616(
        parent=caller_scope,callsite_index=index,callsite=rows[0],
        callsite_artifact=parent_surface[0],callsite_boundary=parent_surface[1],
        call_state=caller_scope.callsite_call_state,callee_artifact=artifact,callee_boundary=boundary,
        entry_binding=entry_binding,
    )
    scope = prove_fresh_real16_chained_invocation_domain_8616(
        project,None,stop_addr,boot=source.boot,boot_recompute=source.boot_recompute,
        chain=link,declared_services=source.declared_services,
    )
    if direct_evidence_deadline_expired_8616(project) or scope is None:
        return _RawCalleeRoute8616.REFUSED, None
    return _RawCalleeRoute8616.SCOPED_BODY, scope



def _bind_deferred_raw_callee_scope_8616(
    caller: _DeclaredInvocationConstruction8616,
    block: IRBlock,
    instruction: IRInstr,
    callsite: DecodedDirectCallsite8616,
    callee_addr: cython.longlong,
) -> tuple[DirectNearCallTargetBinding8616 | None, _RawCalleeRoute8616, Real16InvocationDomain8616 | None]:
    """Bind the exact retained caller before discovering a conditional callee.

    Canonical target gates run before the owned caller factory. A generic
    project lookup may select a different raw caller identity, so construction
    retains this request's artifact, boundary and declaration throughout.
    """
    invocation: object
    from inertia.semantics.direct_near_call_target_binding import (
        _construct_direct_near_call_target_binding_from_decoded_8616,
    )

    from .real16_invocation_domain import (
        Real16CallInvocation8616,
        _construct_declared_invocation_domain_8616,
        _invocation_use_bound_8616,
    )

    invocation = None
    attempted = False

    def construct() -> Real16CallInvocation8616 | None:
        """Capture the exact caller once after the last native binding callback."""
        constructed: object
        nonlocal invocation, attempted
        if attempted:
            return None
        attempted = True
        constructed = _construct_declared_invocation_domain_8616(caller)
        if constructed is None:
            return None
        parent, _derived = constructed
        if not _invocation_use_bound_8616(
            parent, project=caller.project, block=block,
            callsite_addr=caller.callsite_addr, target_addr=callee_addr,
        ):
            return None
        invocation = Real16CallInvocation8616(
            parent, caller.callsite_addr, callee_addr, caller.project, block,
        )
        return invocation

    binding = _construct_direct_near_call_target_binding_from_decoded_8616(
        caller.project, block=block, instruction=instruction, decoded=callsite, factory=construct,
    )
    if (invocation is None or binding.invocation is not invocation
            or binding.failure is not None or not binding.stats.closed
            or direct_evidence_deadline_expired_8616(caller.project)):
        return binding, _RawCalleeRoute8616.REFUSED, None
    route, scope = _raw_callee_call_scope_8616(
        caller.project, callee_addr, callsite, invocation.premise, binding,
    )
    return binding, route, scope


def _deferred_declared_raw_callee_scope_8616(
    project: object,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    block: IRBlock,
    instruction: IRInstr,
    callsite: DecodedDirectCallsite8616,
    callee_addr: cython.longlong,
    records: object,
) -> object:
    """Construct the declared caller once, after ordinary callee intake when possible.

    An open indirect edge needs the authenticated caller prefix before its
    conditional native boundary can be discovered. Bind that prefix through
    the ordinary target owner, then retain the raw scoped callee route.
    """
    admission: object
    binding: object
    callee_boundary: object
    constructed: object
    raw: object
    selected: object
    source: object
    from inertia.semantics.direct_near_call_target_binding import (
        _construct_direct_near_call_target_binding_from_decoded_8616,
    )

    from .real16_invocation_domain import (
        DeclaredFunctionEntryLink8616,
        _construct_declared_chained_invocation_domain_8616,
        _DeclaredCallChainConstruction8616,
        _DeclaredInvocationConstruction8616,
        real16_native_census_import_8616,
    )

    source = _invocation_premise_source_8616(project)
    admission = None if source is None else _function_entry_for_head_8616(source, artifact.function_addr)
    if source is None or admission is None:
        return None, _RawCalleeRoute8616.REFUSED, None
    rows = tuple(row for row in builtins.iter(source.callsite_index.for_target(callsite.target_addr))
                 if operator.eq(row.caller_start, callsite.caller_start) and _transported_edge_bound_8616(project, row, callsite))
    if len(rows) != 1:
        return None, _RawCalleeRoute8616.REFUSED, None
    callee_boundary = _scoped_callee_boundary_8616(project, callee_addr, callsite)
    if direct_evidence_deadline_expired_8616(project):
        return None, _RawCalleeRoute8616.REFUSED, None
    if callee_boundary is None:
        caller = _DeclaredInvocationConstruction8616(
            project, DeclaredFunctionEntryLink8616(admission, artifact, boundary),
            callsite.callsite_addr, source.boot, source.boot_recompute,
            entry_call_preservations=records, declared_services=source.declared_services,
        )
        return _bind_deferred_raw_callee_scope_8616(caller, block, instruction, rows[0], callee_addr)
    raw = real16_native_census_import_8616(project, callee_boundary)
    if raw is None or direct_evidence_deadline_expired_8616(project):
        return None, _RawCalleeRoute8616.REFUSED, None
    if not any(item.refusals or any(row.op == "CALL" for row in iter(item.instrs)) for item in iter(raw.blocks)):
        binding, expired = _bind_direct_call_target_8616(
            project, artifact, boundary, block, instruction, callsite.callsite_addr,
            _callsite_window_8616(project, callsite), records, _CallCollectionPhase8616.COMPLETE,
        )
        route = (_RawCalleeRoute8616.UNIVERSAL_BODY
                 if not expired and binding is not None and binding.failure is None
                 else _RawCalleeRoute8616.REFUSED)
        return binding, route, None

    selected = _chain_callee_surface_8616(project, raw, callee_boundary, callsite)
    if selected is None:
        return None, _RawCalleeRoute8616.REFUSED, None
    raw, callee_boundary = selected

    def bind(factory: Callable[[], Real16CallInvocation8616 | None]) -> DirectNearCallTargetBinding8616:
        """Canonical Semantics runs all native gates before IR's owned factory."""
        return _construct_direct_near_call_target_binding_from_decoded_8616(
            project, block=block, instruction=instruction, decoded=rows[0], factory=factory,
        )

    request = _DeclaredCallChainConstruction8616(
        _DeclaredInvocationConstruction8616(
            project, DeclaredFunctionEntryLink8616(admission, artifact, boundary),
            callsite.callsite_addr, source.boot, source.boot_recompute,
            entry_call_preservations=records, declared_services=source.declared_services,
        ), source.callsite_index, rows[0], block, raw, callee_boundary, bind,
    )
    constructed = _construct_declared_chained_invocation_domain_8616(request)
    if constructed is None or direct_evidence_deadline_expired_8616(project):
        return None, _RawCalleeRoute8616.REFUSED, None
    binding, scope = constructed
    return binding, _RawCalleeRoute8616.SCOPED_BODY, scope



def _boot_service_callee_retry_8616(
    source: Real16InvocationSource8616,
    caller_addr: cython.longlong,
    binding: DirectNearCallTargetBinding8616 | None,
) -> cython.bint:
    """Schedule a boot-rooted call whose callee has declared service sites."""
    from .real16_invocation_domain import Real16InvocationFailure8616, _invocation_boot_evidence_8616

    if binding is None or not any(service.caller_addr == binding.target_addr for service in source.declared_services):
        return False
    boot = _invocation_boot_evidence_8616(source.boot)
    return not isinstance(boot, Real16InvocationFailure8616) and boot.entry_linear == caller_addr


def _deferred_boot_raw_callee_scope_8616(
    project: object, artifact: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616,
    block: IRBlock, instruction: IRInstr, entry: DecodedDirectCallsite8616,
    callee_addr: cython.longlong, records: object, source: Real16InvocationSource8616,
) -> tuple[DirectNearCallTargetBinding8616 | None, _RawCalleeRoute8616, Real16InvocationDomain8616 | None]:
    """Bind the callee to an ordinary registered boot prefix ending before this CALL."""
    from inertia.semantics.direct_near_call_target_binding import (
        _construct_direct_near_call_target_binding_from_decoded_8616,
    )

    from .real16_invocation_domain import (
        Real16CallInvocation8616,
        _invocation_use_bound_8616,
        prove_real16_invocation_domain_8616,
    )

    surface = _caller_premise_surface_8616(project, artifact.function_addr)
    if surface is None or surface[0] is not artifact or surface[1] is not boundary:
        return None, _RawCalleeRoute8616.REFUSED, None
    prefix_sites = _prefix_call_sites_8616(artifact, entry.callsite_addr)
    prior = tuple(record for record in records if record.callsite_addr in prefix_sites and record.failure is None)

    def construct() -> Real16CallInvocation8616 | None:
        """Authenticate the exact boot prefix after the target owner's last native read."""
        if direct_evidence_deadline_expired_8616(project):
            return None
        parent = prove_real16_invocation_domain_8616(
            project, surface[2], entry.callsite_addr, boot=source.boot, boot_recompute=source.boot_recompute,
            declared_services=source.declared_services, entry_call_preservations=prior,
        )
        if not _invocation_use_bound_8616(
            parent, project=project, block=block, callsite_addr=entry.callsite_addr, target_addr=callee_addr,
        ):
            return None
        return Real16CallInvocation8616(parent, entry.callsite_addr, callee_addr, project, block)

    binding = _construct_direct_near_call_target_binding_from_decoded_8616(
        project, block=block, instruction=instruction, decoded=entry, factory=construct,
    )
    invocation = binding.invocation
    if invocation is None or not binding.complete or direct_evidence_deadline_expired_8616(project):
        return binding, _RawCalleeRoute8616.REFUSED, None
    route, scope = _raw_callee_call_scope_8616(
        project, callee_addr, entry, invocation.premise, binding, through_return=True,
    )
    return binding, route, scope


@cython.ccall
def _pending_declared_binding_8616(
    project: object, artifact: IRFunctionArtifact,
    binding: object, phase: _CallCollectionPhase8616,
) -> cython.bint:
    """Select declared intake for a selector refusal or incomplete body retry."""
    source: object
    from inertia.semantics.direct_near_call_target_binding import DirectNearCallTargetBindingFailure8616

    if binding is None:
        return False
    selector_pending = (phase is _CallCollectionPhase8616.COMPLETE
                        and binding.failure is DirectNearCallTargetBindingFailure8616.SELECTOR_WINDOW_UNPROVED)
    body_pending = (phase is _CallCollectionPhase8616.DECLARED_CALLEE
                    and binding.failure is None and binding.invocation is None)
    if not (selector_pending or body_pending):
        return False
    source = _invocation_premise_source_8616(project)
    return source is not None and (
        _function_entry_for_head_8616(source, artifact.function_addr) is not None
        or (body_pending and _boot_service_callee_retry_8616(source, artifact.function_addr, binding))
    )


@cython.ccall
def _resolved_raw_callee_scope_8616(
    project: object, artifact: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616,
    block: IRBlock, instruction: IRInstr, entry: object,
    candidate_addr: cython.longlong, binding: object,
    records: object, deferred: cython.bint,
    resolution: _CalleeResolution8616,
) -> tuple[DirectNearCallTargetBinding8616 | None, _RawCalleeRoute8616, Real16InvocationDomain8616 | None]:
    """Keep ordinary scope transport unchanged while selecting deferred declared input."""
    constructed: object
    universal: object
    if entry is not None and (deferred or (binding is not None and binding.invocation is not None)):
        universal, _ = _callee_closure_8616(project, candidate_addr, resolution, callsite=entry)
        if (universal is not None and _fresh_universal_closure_verdict_8616(universal)
                and "cs" in _callee_preserved_registers_8616(universal)):
            # This certificate selects the route only. The caller target and
            # callee closure are revalidated after all native binding callbacks.
            if deferred:
                binding, expired = _bind_direct_call_target_8616(
                    project, artifact, boundary, block, instruction, entry.callsite_addr,
                    _callsite_window_8616(project, entry), records, _CallCollectionPhase8616.COMPLETE,
                )
                if expired or binding is None or binding.failure is not None:
                    return binding, _RawCalleeRoute8616.REFUSED, None
            return binding, _RawCalleeRoute8616.UNIVERSAL_BODY, None
    if deferred and entry is not None:
        source = _invocation_premise_source_8616(project)
        if source is not None and _function_entry_for_head_8616(source, artifact.function_addr) is None:
            constructed, route, scope = _deferred_boot_raw_callee_scope_8616(
                project, artifact, boundary, block, instruction, entry, candidate_addr, records, source,
            )
        else:
            constructed, route, scope = _deferred_declared_raw_callee_scope_8616(
                project, artifact, boundary, block, instruction, entry, candidate_addr, records,
            )
        return binding if constructed is None else constructed, route, scope
    if binding is not None and binding.invocation is not None and entry is not None:
        route, scope = _raw_callee_call_scope_8616(
            project, candidate_addr, entry, binding.invocation.premise, binding,
        )
        return binding, route, scope
    return binding, _RawCalleeRoute8616.UNIVERSAL_BODY, None


def _return_call_evidence_8616(
    project: object, artifact: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616,
    entry: DecodedDirectCallsite8616, domain: Real16InvocationDomain8616,
    resolution: _CalleeResolution8616,
) -> object:
    """Bind a supplied return witness to the exact caller row before consuming its effects."""
    from .invocation_indirect_target import InvocationIndirectTarget8616
    from .real16_invocation_domain import Real16CallChainLink8616, Real16InvocationDomain8616

    if type(domain) is not Real16InvocationDomain8616 or domain.project is not project:
        return None
    chain = domain.chain
    if (type(chain) is not Real16CallChainLink8616 or chain.callsite_artifact is not artifact
            or chain.callsite_boundary is not boundary or chain.entry_binding is None):
        return None
    if entry.caller_start != chain.callsite.caller_start or not _transported_edge_bound_8616(project, chain.callsite, entry):
        return None
    encoded = entry.encoded_near_coordinates()
    if encoded is None or encoded[1] != chain.callee_artifact.function_addr:
        return None
    if not any(row.addr == domain.callsite_addr and row.op == "RET"
               for block in chain.callee_artifact.blocks for row in block.instrs):
        view = _indirect_callee_view_8616(project, chain.callee_artifact, chain.callee_boundary, domain)
        if (view is None or type(view.discovery) is not InvocationIndirectTarget8616
                or view.discovery.return_spill is None
                or view.discovery.instruction_addr != domain.callsite_addr or not view.complete_for(domain)):
            return None
    closure, refusal = _callee_closure_8616(project, encoded[1], resolution, domain, entry)
    if closure is None:
        return None
    return entry, closure, encoded[1], refusal, chain.entry_binding


def _verified_return_closure_8616(
    project: object, artifact: IRFunctionArtifact, boundary: ExactFunctionRangeBoundary8616,
    entry: DecodedDirectCallsite8616, closure: SegmentEffectClosureResult8616,
    callee_scope: Real16InvocationDomain8616 | None, resolution: _CalleeResolution8616,
) -> SegmentEffectClosureResult8616:
    """Rebind a chain-bound callee to the census through its own RET.

    An entry-scope closure keeps every interior CALL row of the callee as a
    conditional site, so no caller census can cross that callee: the nested
    return replay needs the return partition of a census that carried the
    interior proofs through the exact RET. That replay consumes the
    entry-scope closure's own bound interior proofs — register calls and
    direct calls alike — under the identical transported chain, and the
    retained witness rebinds through the exact caller row. Any refusal, and
    any rebound closure that is not complete under the return domain, keeps
    the entry-scope closure unchanged, so the caller's typed refusal stands.
    """
    from .real16_invocation_domain import (
        Real16CallChainLink8616,
        prove_fresh_real16_chained_invocation_domain_8616,
    )

    if callee_scope is None or type(callee_scope.chain) is not Real16CallChainLink8616:
        return closure
    chain = callee_scope.chain
    proofs = tuple(closure.state.call_preservations)
    if not proofs:
        return closure
    returns = tuple(
        row.addr for block in iter(chain.callee_artifact.blocks) for row in iter(block.instrs)
        if row.op == "RET" and type(row.addr) is int
    )
    if len(returns) != 1:
        return closure
    terminal = prove_fresh_real16_chained_invocation_domain_8616(
        project, None, returns[0], boot=callee_scope.boot, boot_recompute=callee_scope.boot_recompute,
        chain=chain, call_preservations=proofs, entry_call_preservations=callee_scope.entry_call_preservations,
        declared_services=callee_scope.declared_services,
    )
    if terminal is None or _resolution_deadline_expired_8616(project, resolution.deadline):
        return closure
    retained = _return_call_evidence_8616(project, artifact, boundary, entry, terminal, resolution)
    if retained is None:
        return closure
    rebound = cast(SegmentEffectClosureResult8616, retained[1])
    return rebound if rebound.complete_for(terminal) else closure


@cython.ccall
def _resolve_callsite_evidence_8616(
    project: object,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    block: IRBlock,
    instruction: IRInstr,
    *,
    index: DecodedDirectCallsiteIndex8616,
    decoded_by_addr: object,
    resolution: _CalleeResolution8616,
    entry_call_preservations: object,
    collection_phase: _CallCollectionPhase8616,
    return_domain: Real16InvocationDomain8616 | None = None,
) -> object:
    """Bind the caller target before starting potentially recursive callee proof."""
    binding: object
    callsite_addr: object
    closure: object
    entry: object
    window: object
    candidate_addr: object
    callsite_addr = instruction.addr if type(instruction.addr) is int else None
    entry = (
        None
        if callsite_addr is None
        else _decoded_entry_for_callsite_8616(
            index, boundary, decoded_by_addr, callsite_addr, resolution.resolver,
        )
    )
    if return_domain is not None and entry is not None:
        retained = _return_call_evidence_8616(project, artifact, boundary, entry, return_domain, resolution)
        if retained is not None:
            return retained
    window = None if entry is None else _callsite_window_8616(project, entry)
    binding, expired = _bind_direct_call_target_8616(
        project,
        artifact,
        boundary,
        block,
        instruction,
        callsite_addr,
        window,
        entry_call_preservations,
        collection_phase, defer_declared_scope=True,
    )
    if expired:
        return None
    callee: SegmentEffectClosureResult8616 | None = None
    callee_addr: int | None = None
    callee_refusal: EntryDomainCallPreservationFailure8616 | None = None
    # A deferred symbolic target cannot identify a callee yet. Its binding
    # remains on the refusal record so the completed caller pool can retry it.
    # Constant operands need no symbolic binding and keep their existing route.
    deferred_declared = _pending_declared_binding_8616(project, artifact, binding, collection_phase)
    if window is not None and (binding is None or binding.failure is None or deferred_declared):
        for candidate_addr in window[2]:
            binding, route, callee_scope = _resolved_raw_callee_scope_8616(
                project, artifact, boundary, block, instruction, entry, candidate_addr,
                binding, entry_call_preservations, deferred_declared, resolution,
            )
            if route is _RawCalleeRoute8616.REFUSED:
                callee_refusal = EntryDomainCallPreservationFailure8616.CALLEE_INCOMPLETE
                continue
            closure, refusal = _callee_closure_8616(
                project, candidate_addr, resolution, callsite=entry,
                invocation_scope=callee_scope,
            )
            if closure is not None:
                callee = _verified_return_closure_8616(
                    project, artifact, boundary, entry, closure, callee_scope, resolution,
                )
                callee_addr = candidate_addr
                callee_refusal = None
                break
            callee_refusal = refusal
    elif window is not None and binding is not None and binding.failure is _selector_window_binding_failure_8616():
        # The target proof refused before callee lookup. Preserve that distinction
        # even when a later helper lookup also finds no independent evidence.
        callee_refusal = EntryDomainCallPreservationFailure8616.SELECTOR_WINDOW_UNPROVED
    if direct_evidence_deadline_expired_8616(project):
        return None
    return entry, callee, callee_addr, callee_refusal, binding


@cython.ccall
def prove_entry_domain_call_preservation_8616(
    project: object,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    block: IRBlock,
    instruction: IRInstr,
    *,
    index: DecodedDirectCallsiteIndex8616,
    decoded_by_addr: object,
    resolution: _CalleeResolution8616,
    entry_call_preservations: object = (),
    collection_phase: _CallCollectionPhase8616 = _CallCollectionPhase8616.COMPLETE,
    return_domain: Real16InvocationDomain8616 | None = None,
) -> EntryDomainCallPreservation8616:
    """Produce one bound callsite CS-preservation proof or typed refusal.

    The candidate is assembled from retained evidence first; the shared
    revalidation routine then decides the verdict, so a refused record and an
    admitted one differ only in what the identical checks could prove.

    ``entry_call_preservations`` is the in-flight record pool already
    collected for this caller in the same import session; it feeds the
    chained caller-domain premise consulted only when the Semantics
    binding's all-fetch-windows selector bound cannot discharge the call.
    ``collection_phase`` defaults to the standalone ``COMPLETE`` contract;
    the collector's first pass declares ``RECORD_POOL`` to defer that
    premise leg until the pool exists.
    """
    callee_addr: object
    callee_refusal: object
    callsite_addr: object
    entry: object
    failure: object
    helper: object
    resolved: object
    callsite_addr = instruction.addr if type(instruction.addr) is int else None
    if direct_evidence_deadline_expired_8616(project):
        return _refused_result_8616(
            artifact,
            boundary,
            block,
            instruction,
            index,
            None,
            None,
            callsite_addr,
            None,
            EntryDomainCallPreservationFailure8616.BUDGET_EXHAUSTED,
        )
    if type(collection_phase) is not _CallCollectionPhase8616:
        raise TypeError("collection phase must be a typed collection stage")
    resolved = _resolve_callsite_evidence_8616(
        project,
        artifact,
        boundary,
        block,
        instruction,
        index=index,
        decoded_by_addr=decoded_by_addr,
        resolution=resolution,
        entry_call_preservations=entry_call_preservations,
        collection_phase=collection_phase, return_domain=return_domain,
    )
    if resolved is None:
        return _budget_exhausted_call_records_8616(
            artifact, boundary, ((block, instruction),), index,
        )[0]
    entry, callee, callee_addr, callee_refusal, binding = resolved
    candidate = EntryDomainCallPreservation8616(
        artifact=artifact,
        boundary=boundary,
        block=block,
        instruction=instruction,
        index=index,
        entry=entry,
        callee=callee,
        binding=binding,
        callsite_addr=callsite_addr if callsite_addr is not None else -1,
        target_addr=(
            entry.target_addr if callee_addr is None else callee_addr
        ) if entry is not None else None,
        failure=None,
        raw_fact_count=1,
        normalized_fact_count=1,
        classified_fact_count=1,
        materialized_count=1,
        failure_count=0,
    )
    with segment_call_dependency_traversal_scope_8616():
        failure = _preservation_failure_8616(candidate)
    if (
        failure is EntryDomainCallPreservationFailure8616.CALLEE_UNRESOLVED
        and callee_refusal is not None
    ):
        failure = callee_refusal
    if failure is not None and candidate.callee is None:
        helper = _stack_probe_helper_evidence_8616(project, candidate)
        if helper is not None:
            # A byte-matched probe helper carries segment preservation in its
            # template identity instead of a RET-based callee closure.
            helper_candidate = replace(candidate, helper_evidence=helper)
            with segment_call_dependency_traversal_scope_8616():
                if _preservation_failure_8616(helper_candidate) is None:
                    return helper_candidate
    if failure is None:
        return candidate
    return EntryDomainCallPreservation8616(
        artifact=artifact,
        boundary=boundary,
        block=block,
        instruction=instruction,
        index=index,
        entry=entry,
        callee=callee,
        binding=binding,
        callsite_addr=candidate.callsite_addr,
        target_addr=candidate.target_addr,
        failure=failure,
        raw_fact_count=1,
        normalized_fact_count=1,
        classified_fact_count=0,
        materialized_count=0,
        failure_count=1,
    )


@cython.ccall
def entry_domain_caller_boundary_8616(
    project: object,
    function: object,
    function_addr: cython.longlong,
) -> ExactFunctionRangeBoundary8616 | None:
    """Resolve the caller's exact frontend boundary for the domain proof.

    An owned ``ExactFunctionRangeBoundary8616`` import surface supplies its own
    census directly; any other recovered function resolves through the shared
    boundary owners. A boundary whose root or project disagrees with the
    in-flight artifact is refused rather than repaired.
    """
    boundary: object
    if isinstance(function, ExactFunctionRangeBoundary8616):
        boundary = function
    else:
        boundary = _exact_boundary_for_8616(project, function_addr)
    if (
        boundary is None
        or boundary.project is not project
        or operator.ne(boundary.addr, function_addr)
    ):
        return None
    return boundary


@cython.ccall
def _selector_window_binding_failure_8616() -> object:
    """Return the Semantics-owned selector-window refusal enum member.

    Imported lazily for the same package initialization-order reason as
    the binding owner itself.
    """
    from inertia.semantics.direct_near_call_target_binding import (
        DirectNearCallTargetBindingFailure8616,
    )

    return DirectNearCallTargetBindingFailure8616.SELECTOR_WINDOW_UNPROVED


def _budget_exhausted_call_records_8616(
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    calls: object,
    index: DecodedDirectCallsiteIndex8616 | None = None,
) -> tuple[EntryDomainCallPreservation8616, ...]:
    """Account every pending call as a typed refusal after request expiry."""
    return tuple(
        _refused_result_8616(
            artifact,
            boundary,
            block,
            instruction,
            index,
            None,
            None,
            instruction.addr if type(instruction.addr) is int else None,
            None,
            EntryDomainCallPreservationFailure8616.BUDGET_EXHAUSTED,
        )
        for block, instruction in iter(calls)
    )


@contextmanager
def _collection_premise_resolution_8616(project: object) -> Iterator[None]:
    """Share premise accounting across both CALL passes and nested collections.

    This scope owns only the work budget and in-flight recursion state. It
    neither retains proof verdicts nor widens the independent replay scope.
    An enclosing premise request keeps ownership of its existing session.
    """
    if _active_premise_resolution_8616(project) is not None:
        yield
        return
    surface = cast(_PremiseResolutionSurface8616, project)
    surface._inertia_entry_domain_premise_resolution_8616 = _PremiseResolution8616(
        deadline=_active_direct_evidence_deadline_8616(project),
    )
    try:
        yield
    finally:
        surface._inertia_entry_domain_premise_resolution_8616 = None


@cython.ccall
def _entry_retry_phase_8616(
    record: EntryDomainCallPreservation8616, *, declared_entry: cython.bint,
) -> _CallCollectionPhase8616 | None:
    """Schedule only unresolved obligations for which entry evidence can help."""
    binding: object
    binding = record.binding
    if binding is None:
        return None
    if binding.failure is _selector_window_binding_failure_8616():
        return _CallCollectionPhase8616.COMPLETE
    if (declared_entry and record.failure in (
            EntryDomainCallPreservationFailure8616.CALLEE_INCOMPLETE,
            EntryDomainCallPreservationFailure8616.DEPENDENCY_UNPROVEN,
    )
            and binding.failure is None and binding.invocation is None):
        return _CallCollectionPhase8616.DECLARED_CALLEE
    return None


@dataclasses.dataclass
class _DeclaredRetryWork8616:
    """Schedule optional retries within one collection and its live traversal.

    After a successful retry, two consecutive incomplete attempts for the
    same target and phase give a local cost estimate. If neither would fit,
    keep the first-pass binding
    and explicitly defer this retry. This never predicts its semantic result
    or authorizes any consumption. Independent targets get their own attempt.
    """

    owner: object = None
    target: int | None = None
    phase: _CallCollectionPhase8616 | None = None
    seen_success: bool = False
    latest: int = 0
    previous: int = 0

    def attempt(
        self, record: EntryDomainCallPreservation8616, phase: _CallCollectionPhase8616,
        retry: Callable[[], EntryDomainCallPreservation8616],
    ) -> EntryDomainCallPreservation8616:
        """Charge only real work and retain both binding and counts on deferral."""
        target = None if record.binding is None else record.binding.target_addr
        # Observe only an enclosing ledger. Do not extend a traversal around
        # an independent retry or share its transient proof state.
        with segment_call_dependency_traversal_scope_8616() as traversal:
            before = traversal.census_work_units
            same = (self.owner is traversal and self.phase is phase
                    and target is not None and target == self.target)
            remaining = traversal.census_work_limit - before
            if same and self.seen_success and 0 <= remaining < min(self.previous, self.latest):
                return replace(record, failure=EntryDomainCallPreservationFailure8616.RETRY_DEFERRED)
        result = retry()
        self.owner = traversal
        self.target = target
        self.phase = phase
        self.seen_success = (same and self.seen_success) or result.failure is None
        self.previous = self.latest if same else 0
        self.latest = (
            traversal.census_work_units - before
            if result.failure is EntryDomainCallPreservationFailure8616.CALLEE_INCOMPLETE else 0
        )
        return result


def _collection_index_8616(
    project: object, boundary: ExactFunctionRangeBoundary8616,
    resolver: DirectCallTargetResolver8616, universal_only: cython.bint,
) -> DecodedDirectCallsiteIndex8616:
    """Keep speculative edges local while respecting an existing bound census."""
    if (
        universal_only and boundary.conditional_edges
        and registered_decoded_callsite_index_8616(project, boundary.addr) is None
    ):
        return build_boundary_direct_callsite_index_8616(
            boundary, direct_target_resolver=resolver, retain=False,
        )
    return decoded_callsite_index_for_boundary_8616(
        project, boundary, direct_target_resolver=resolver,
    ).index


def collect_entry_domain_call_preservations_8616(
    project: object,
    artifact: IRFunctionArtifact,
    boundary: ExactFunctionRangeBoundary8616,
    *,
    direct_target_resolver: DirectCallTargetResolver8616,
    selected_callsites: object = None,
    return_domain: Real16InvocationDomain8616 | None = None,
    entry_call_preservations: object = (),
    universal_only: cython.bint = False,
) -> object:
    """Bind every reachable CALL in the in-flight artifact to callee evidence.

    Universal consumers cannot use a caller-specific binding. They retain
    the full first-pass census, including every unresolved call, without
    requesting conditional evidence they would reject at consumption.
    A universal check on provisional switch edges cannot publish them
    as the caller boundary for later project-wide lookups.

    Returns one typed record per CALL instruction in the artifact; callers
    that cannot produce a complete chain keep their default refusal. The
    callsite index is the retained project-boundary inventory, decoded at
    most once per boundary census.
    ``selected_callsites`` restricts collection to explicit instruction addresses
    without rewriting the artifact or granting coverage to omitted calls. The
    default collects all calls; a prefix consumer still proves its whole path
    independently and refuses if any necessary call lacks a valid record.
    An optional return domain supplies a conditional callee witness only for
    the exact retained caller instruction and native callee surface.
    ``entry_call_preservations`` is the pool already proved for this same
    caller surface outside the selection; each collected record is proved
    beside it, exactly as a later prefix row is reached across earlier rows.
    """
    phase: object
    resolution: object
    record: object
    record_index: object
    calls = tuple(
        (block, instruction)
        for block in iter(artifact.blocks)
        for instruction in iter(block.instrs)
        if instruction.op == "CALL" and (selected_callsites is None or instruction.addr in selected_callsites)
    )
    if not calls:
        return ()
    if (
        boundary.project is not project
        or operator.ne(boundary.addr, artifact.function_addr)
    ):
        return tuple(
            _refused_result_8616(
                artifact, boundary, block, instruction, None, None, None,
                instruction.addr if type(instruction.addr) is int else None,
                None,
                EntryDomainCallPreservationFailure8616.CALLER_BINDING_MISMATCH,
            )
            for block, instruction in iter(calls)
        )
    if direct_evidence_deadline_expired_8616(project):
        return _budget_exhausted_call_records_8616(
            artifact, boundary, calls,
        )
    index = _collection_index_8616(project, boundary, direct_target_resolver, universal_only)
    decoded_by_addr = _decoded_instruction_map_8616(boundary)
    if direct_evidence_deadline_expired_8616(project):
        return _budget_exhausted_call_records_8616(
            artifact, boundary, calls, index,
        )
    # One request-scoped session bounds aggregate callee work. An on-demand
    # callee import re-enters this collector through the importer; it joins
    # the active session instead of minting a fresh budget, so nested
    # collections cannot reset the resolution count. The session is restored
    # in finally even when collection raises.
    surface = cast(_CalleeResolutionSurface8616, project)
    resolution = _active_resolution_8616(project)
    root = resolution is None
    if resolution is None:
        resolution = _CalleeResolution8616(
            resolver=direct_target_resolver,
            deadline=_active_direct_evidence_deadline_8616(project),
        )
        surface._inertia_entry_domain_call_resolution_8616 = resolution
    prior_in_flight = resolution.in_flight
    resolution.in_flight = resolution.in_flight | {artifact.function_addr}
    try:
        with _collection_premise_resolution_8616(project):
            records = tuple(
                prove_entry_domain_call_preservation_8616(
                    project, artifact, boundary, block, instruction,
                    index=index, decoded_by_addr=decoded_by_addr,
                    resolution=resolution,
                    entry_call_preservations=entry_call_preservations,
                    collection_phase=_CallCollectionPhase8616.RECORD_POOL, return_domain=return_domain,
                )
                for block, instruction in iter(calls)
            )
            # Second pass: a selector-window refusal or an incomplete callee
            # may need a caller-domain premise, and its census needs
            # the caller's complete in-flight record pool — including records
            # for callsites ordered after this one — so the first pass defers
            # the premise leg entirely and this pass retries once all
            # first-pass records exist. Each retry receives an immutable pool
            # snapshot including freshly checked earlier records and all
            # unchanged later records. Its own slot is replaced only after
            # proof returns, so no candidate can consume its in-flight result.
            # A refused retry retains one typed record, not a doubled ledger.
            if (
                not universal_only
                and not direct_evidence_deadline_expired_8616(project)
                and any(
                    _entry_retry_phase_8616(record, declared_entry=True) is not None
                    for record in iter(records)
                )
                and (source := _invocation_premise_source_8616(project)) is not None
            ):
                declared_entry = _function_entry_for_head_8616(source, artifact.function_addr) is not None
                refreshed_records = list(records)
                retry_work = _DeclaredRetryWork8616() if declared_entry else None
                for record_index, record in enumerate(records):
                    phase = _entry_retry_phase_8616(record, declared_entry=(
                        declared_entry or _boot_service_callee_retry_8616(source, artifact.function_addr, record.binding)
                    ))
                    if phase is not None:
                        retry = partial(
                            prove_entry_domain_call_preservation_8616,
                            project, artifact, boundary, record.block,
                            record.instruction,
                            index=index, decoded_by_addr=decoded_by_addr,
                            resolution=resolution,
                            entry_call_preservations=(*entry_call_preservations, *refreshed_records),
                            collection_phase=phase, return_domain=return_domain,
                        )
                        refreshed_records[record_index] = (
                            retry() if retry_work is None else retry_work.attempt(record, phase, retry)
                        )
                records = tuple(refreshed_records)
            return records
    finally:
        resolution.in_flight = prior_in_flight
        if root and not _resolution_hold_depth_8616(surface):
            surface._inertia_entry_domain_call_resolution_8616 = None
