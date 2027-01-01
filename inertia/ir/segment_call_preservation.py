# cython: language_level=3, infer_types=True
"""Bind proved segment preservation to one exact near CALL, leaf or chained.

Layer: IR.
Responsibility: consume raw caller coverage, a decoded direct-call index and
closed callee state. Preserve only identities unchanged on every returning
exit. A CONST control operand binds by exact full-width callee equality only;
a symbolic operand must bind through the Semantics-owned direct-near target
proof against the decoded index entry's native instruction evidence. When
the all-fetch-selector window cannot discharge that binding, an optional
source-bound ``Real16InvocationDomain8616`` premise may be offered; the
consumed consumption record is then retained on the result and replayed on
every revalidation, so a conditional binding never escapes as a universal
claim. A
non-leaf callee is admitted only through a fully proved acyclic direct-callee
closure: every CALL site recorded in the admitted callee chain must carry
exactly one bound, still-complete proof, inside explicit traversal budgets.
This never proves whole-function equivalence, stack balance, or termination;
it only projects segment identities observed at the callee's admitted RET
exits. Never infer GP preservation, calling conventions, or pointer types.
Owns typed Value, Address, Condition, instruction facts, and lossless
normalization.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import builtins
import dataclasses
import operator
import os
import sys
import time
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import field, replace
from enum import StrEnum
from typing import TYPE_CHECKING, Protocol, TypeGuard, cast

import cython

from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    DecodedDirectCallsite8616,
    DecodedDirectCallsiteIndex8616,
)
from inertia.semantics.scoped_near_memory_target import ScopedNearMemoryTarget8616
from inertia.semantics.scoped_near_register_target import ScopedNearRegisterTarget8616

from .core import IRBlock, IRFunctionArtifact, IRInstr, IRValue, MemSpace, SegmentOrigin
from .ir_boundary_cfg import IRBoundaryCoverageResult8616
from .segment_state_transfer import SEGMENT_REGISTERS

if TYPE_CHECKING:
    from .invocation_indirect_target import InvocationIndirectTarget8616
    from .real16_invocation_domain import (
        Real16CallInvocation8616,
        Real16InvocationDomain8616,
    )
    from .segment_effect_closure import SegmentEffectClosureResult8616


class _DecodedInstructionSurface8616(Protocol):
    """Third-party decoded instruction coordinate consumed from the frontend."""

    address: cython.longlong


class SegmentCallPreservationFailure8616(StrEnum):
    """Stable reasons a call cannot retain segment identities.

    ``CALLEE_NOT_LEAF`` is retained for results produced before acyclic
    dependency-chain admission existed; new evaluations emit the precise
    ``DEPENDENCY_*`` reason instead.
    """

    COVERAGE_INCOMPLETE = "coverage_incomplete"
    PROJECT_MISMATCH = "project_mismatch"
    CALLEE_NOT_LEAF = "callee_not_leaf"
    INDEX_INCOMPLETE = "index_incomplete"
    CALLSITE_UNPROVEN = "callsite_unproven"
    TARGET_MISMATCH = "target_mismatch"
    ACCOUNTING_INCOMPLETE = "accounting_incomplete"
    DEPENDENCY_MISSING = "dependency_missing"
    DEPENDENCY_AMBIGUOUS = "dependency_ambiguous"
    DEPENDENCY_STALE = "dependency_stale"
    DEPENDENCY_CYCLE = "dependency_cycle"
    DEPENDENCY_BUDGET_EXHAUSTED = "dependency_budget_exhausted"


_SEGMENT_CALL_DEPENDENCY_MAX_DEPTH_8616: cython.longlong = 16
_SEGMENT_CALL_DEPENDENCY_MAX_CLOSURES_8616: cython.longlong = 64
_SEGMENT_CALL_DEPENDENCY_MAX_PROOFS_8616: cython.longlong = 256


@dataclasses.dataclass(frozen=True, )
class DeclaredInvocationConstructionKey8616:
    """Active-only coordinates for one pending declared prefix construction.

    Equivalent input wrappers cannot create another resource slot for the same
    project/function/callsite. This key grants no proof or cached verdict.
    """

    project_identity: cython.longlong
    function_addr: cython.longlong
    callsite_addr: cython.longlong


@cython.dataclasses.dataclass()
class SegmentCallDependencyTraversal8616:
    """Bounded one-shot traversal state for dependency-closure evaluation.

    Completed-node keys are ``id()`` identities; every keyed object stays reachable from the
    root result for the whole traversal, so no identifier can be recycled
    while these maps live. ``active_*`` is the DFS stack used for cycle
    detection. Pending declared constructions use active-only project/function/callsite
    coordinates in the same domain stack; they never create cached verdicts.
    ``*_verdicts`` memoizes completed nodes so shared callees in a
    DAG are revalidated once instead of exponentially.
    """

    active_domains: set[int] = field(default_factory=set)
    domain_verdicts: dict[int, bool] = field(default_factory=dict)
    retained_domains: dict[int, Real16InvocationDomain8616] = field(default_factory=dict)
    #: Data-only current construction/replay captures. The same retained domain
    #: pins each key; no callback or semantic reuse is authorized by this map.
    invocation_prefixes: object = field(default_factory=dict)
    remaining_domains: cython.longlong = _SEGMENT_CALL_DEPENDENCY_MAX_CLOSURES_8616
    #: Explicit shared request allowance; independent of local operation limits.
    census_work_limit: cython.longlong = 20000
    #: Local selector-batch allowance, inherited without nested renewal.
    selector_batch_work_limit: cython.longlong = 20000
    census_work_units: cython.longlong = 0
    #: Boundaries whose synchronous census snapshot already charged this
    #: traversal; re-validating the identical boundary re-derives no new
    #: snapshot work, so its units are charged once per traversal.
    census_charged_boundaries: object = field(default_factory=set)
    census_deadline: float | None = None
    #: Temporary operation cap; never replaces or renews the request deadline.
    census_local_deadline: float | None = None
    active_closures: set[int] = field(default_factory=set)
    active_proofs: set[int] = field(default_factory=set)
    closure_verdicts: dict[int, SegmentCallPreservationFailure8616 | None] = field(default_factory=dict)
    #: Pin each candidate alongside its verdict so a later proof cannot reuse its id.
    proof_verdicts: dict[int, tuple[SegmentCallPreservationResult8616, tuple[SegmentCallPreservationFailure8616 | None, Real16CallInvocation8616 | None]]] = field(default_factory=dict)
    remaining_closures: cython.longlong = _SEGMENT_CALL_DEPENDENCY_MAX_CLOSURES_8616
    remaining_proofs: cython.longlong = _SEGMENT_CALL_DEPENDENCY_MAX_PROOFS_8616
    #: Request-local advice to use the ordinary bounded fixpoint after an
    #: unsuccessful optional ordering attempt. No graph, state or verdict is
    #: retained; even changed geometry remains safe on the ordinary path.
    callee_default_order: object = field(default_factory=set)
    #: Settled ``complete`` revalidations of frozen proof/projection results,
    #: keyed by ``id()`` with the object retained beside the verdict so its
    #: identifier cannot be recycled while the request lives. Only proven
    #: ``True`` verdicts are recorded; an early refusal is always re-derived
    #: so a later admission inside the same request can still settle it.
    complete_revalidations: dict[int, tuple[object, bool]] = field(default_factory=dict)
    #: Boot recomputations settled inside this synchronous traversal, keyed by
    #: ``(id(boot), id(boot_recompute))``; the boot object and the recompute
    #: authority are retained beside the result so no identifier is recycled
    #: while the traversal lives. A recompute re-derives the boot from the
    #: boot's own retained MZ snapshot, so one traversal replays it once per
    #: pair. Only successful recomputations settle; a recompute that raised
    #: re-runs on the next read. The map dies with the traversal.
    boot_recomputations: dict[tuple[int, int], tuple[object, object, object]] = field(default_factory=dict)
    #: First spill candidate per live invocation and decoded CALL. Only a
    #: request for independent rediscovery, never a settled projection.
    spill_candidates: dict[tuple[int, int], InvocationIndirectTarget8616] = field(default_factory=dict)
    #: Indirect-target rediscoveries settled inside this synchronous traversal,
    #: keyed by the identity of the discovery and of each authority the walk
    #: reads. The entry retains those objects, the seed authority the walk ran
    #: under and its result: no identifier is recycled while the traversal
    #: lives, and a changed seed authority is never served. Only a walk equal
    #: to its retained receipt settles. The map dies with the traversal.
    indirect_rediscoveries: dict[tuple[int, ...], tuple[object, ...]] = field(default_factory=dict)
    #: Feasibility crossings settled inside this synchronous traversal, keyed
    #: by ``id()`` of the caller artifact, the CALL address and ``id()`` of the
    #: callee artifact. The entry (``_SettledFeasibilityCrossing8616`` in the
    #: invocation-domain owner) retains those objects, the census context and
    #: incoming state it ran under and its result, so no identifier is
    #: recycled while the traversal lives. The invocation-domain owner refuses
    #: a settled entry under another state, context authority, effect owner or
    #: callee surface. Only a crossing that applied settles; a refusal is
    #: derived again. The map dies with the traversal.
    feasibility_crossings: dict[tuple[int, int, int], object] = field(default_factory=dict)
    #: Byte censuses of universal leaf callees settled inside this synchronous
    #: traversal, keyed by ``id()`` of the callee's imported boundary. The entry
    #: (``_CensusedLeafCallee8616`` in the invocation-domain owner) retains that
    #: boundary, the census context it ran under and the bytes it derived, so no
    #: identifier is recycled while the traversal lives. The invocation-domain
    #: owner refuses a settled entry under another root, image or selector or a
    #: surface no longer current; a census that failed derives again. The map
    #: dies with the traversal.
    censused_leaf_callees: dict[int, object] = field(default_factory=dict)
    #: Data-only typed refusals retained so a later stop of the same root does
    #: not re-derive an identical refusal. ``unsimulable_callees`` keeps, per
    #: ``id()`` of a callee artifact, the ``(artifact, block, instruction)`` of
    #: an ordinary CALL that callee's head block makes before any transfer
    #: row: no simulation of it closes. ``root_row_refusals`` keeps, per
    #: ``id()`` of a root artifact, every typed row refusal a root census
    #: observed under that root. Each map retains its key's object, so no
    #: identifier is recycled while the map lives. Neither map is a verdict or
    #: a positive cache: only a stop that follows a recorded row inherits.
    unsimulable_callees: object = field(default_factory=dict)
    root_row_refusals: object = field(default_factory=dict)
    #: Stops that inherited a recorded refusal instead of deriving, keyed by
    #: the retained record and counted per traversal. Diagnostic evidence of
    #: avoided work; never consulted by any admission.
    root_row_refusal_inheritances: object = field(default_factory=dict)
    #: Data-only parent replays a chain seed already accepted in this
    #: traversal: ``id(domain) -> (domain, derivation)``. The same retained
    #: domain pins each key. A later seed of the identical parent domain may
    #: recall the accepted replay instead of deriving it again
    #: (``_accepted_chain_parent_replay_8616`` in the invocation-domain
    #: owner), only while that domain's live channels still authenticate.
    #: Nothing else consults this map: it is no verdict and no proof.
    chain_parent_replays: object = field(default_factory=dict)
    #: Nested boot-return records settled inside this synchronous traversal:
    #: typed request key (``BootReturnRecordKey8616`` in the boot-return
    #: owner) -> ``_SettledBootReturnRecord8616``, which retains the key and
    #: every input object, so no identifier is recycled while the traversal
    #: lives. A request with any other input derives again, and the owner
    #: withdraws a settled record whose return domain no longer
    #: authenticates (linked bytes, boot authority, census deadline). The map
    #: dies with the traversal. Nothing else consults it: it is no verdict
    #: and no proof, and every consumer still authenticates a recalled
    #: record at its own native row.
    boot_return_records: object = field(default_factory=dict)


    @property
    def effective_census_deadline_8616(self) -> float | None:
        """Return the tighter request/local bound without changing either owner."""
        if self.census_deadline is None:
            return self.census_local_deadline
        if self.census_local_deadline is None:
            return self.census_deadline
        return min(self.census_deadline, self.census_local_deadline)


_AMBIENT_DEPENDENCY_TRAVERSAL_8616: ContextVar[SegmentCallDependencyTraversal8616 | None] = ContextVar(
    "x86_16_segment_call_dependency_traversal_8616", default=None,
)


def _ambient_complete_revalidation_store_8616() -> dict[int, tuple[object, bool]] | None:
    """Return the live request-local verdict map, or ``None`` outside a request.

    An ambient dependency traversal is the innermost request authority and
    wins when present. Otherwise the ambient native import session owns the
    same request-local contract for call paths — such as native census and
    scoped-output authentication — that run under ``native_import_request``
    without opening a dependency traversal. Either way the map dies with the
    request that produced it.
    """
    traversal = _AMBIENT_DEPENDENCY_TRAVERSAL_8616.get()
    if traversal is not None:
        return traversal.complete_revalidations
    from .native_import_surface_cache import _ACTIVE
    session = _ACTIVE.get()
    return None if session is None else cast(dict[int, tuple[object, bool]], session.complete_revalidations)


@cython.ccall
def ambient_complete_revalidation_8616(result: object) -> cython.bint:
    """Return whether ``result`` already revalidated complete in this request.

    A settled verdict means the frozen proof or projection result was fully
    rederived under the ambient request; only proven ``True`` verdicts are
    recorded, so a cached answer can never survive an admission that would
    change it. Outside an ambient request this is always ``False`` and every
    ``complete`` re-derives as before.
    """
    store = _ambient_complete_revalidation_store_8616()
    if store is None:
        return False
    entry = store.get(id(result))
    return bool(entry is not None and entry[0] is result and entry[1] is True)


@cython.ccall
def settle_complete_revalidation_8616(result: object) -> None:
    """Record that a frozen result revalidated complete under the ambient request.

    The retained object pins its own ``id()`` for the request lifetime, so no
    recycled identifier can inherit the settled verdict. A refusal is never
    recorded: the next ``complete`` re-derives and can still settle once the
    missing evidence is admitted inside the same request.
    """
    store = _ambient_complete_revalidation_store_8616()
    if store is not None:
        store[id(result)] = (result, True)


@cython.ccall
def traversal_boot_recomputation_8616(boot: object, boot_recompute: object) -> object:
    """Return the boot recomputation the ambient traversal already replayed.

    ``None`` means no traversal is ambient or this ``(boot, authority)`` pair
    was not replayed in it: the caller re-derives. The boot object and the
    authority are compared by identity, so an equal look-alike is its own
    replay and no verdict ever leaves the traversal that produced it.
    """
    traversal = _AMBIENT_DEPENDENCY_TRAVERSAL_8616.get()
    if traversal is None:
        return None
    entry = traversal.boot_recomputations.get((id(boot), id(boot_recompute)))
    return None if entry is None else entry[2]


@cython.ccall
def settle_boot_recomputation_8616(boot: object, boot_recompute: object, recomputed: object) -> None:
    """Record one successful boot recomputation for the ambient traversal."""
    traversal = _AMBIENT_DEPENDENCY_TRAVERSAL_8616.get()
    if traversal is not None:
        traversal.boot_recomputations[(id(boot), id(boot_recompute))] = (boot, boot_recompute, recomputed)


def _indirect_rediscovery_key_8616(
    discovery: object, authorities: tuple[object, ...],
) -> tuple[cython.longlong, ...]:
    """Key one indirect-target rediscovery by its discovery and its authorities."""
    keys: list[cython.longlong] = [id(discovery)]
    authority: object
    for authority in builtins.iter(authorities):
        keys.append(id(authority))
    return tuple(keys)


@cython.ccall
def traversal_indirect_rediscovery_8616(
    discovery: object, authorities: tuple[object, ...], seed: object,
) -> object:
    """Return the indirect-target rediscovery the ambient traversal already walked.

    ``None`` means no traversal is ambient, this discovery was not walked in
    it under these authorities, or the seed authority differs from the one it
    was walked under: the caller walks again. The entry retains its objects
    beside the key, so an equal look-alike is its own walk.
    """
    traversal = _AMBIENT_DEPENDENCY_TRAVERSAL_8616.get()
    if traversal is None:
        return None
    entry = traversal.indirect_rediscoveries.get(_indirect_rediscovery_key_8616(discovery, authorities))
    if entry is None or entry[0] is not discovery:
        return None
    if type(entry[1]) is not tuple:
        return None
    retained = entry[1]
    if operator.ne(len(retained), len(authorities)):
        return None
    for retained_authority, authority in builtins.zip(retained, authorities, strict=True):
        if retained_authority is not authority:
            return None
    if operator.ne(entry[2], seed):
        return None
    return entry[3]


@cython.ccall
def settle_indirect_rediscovery_8616(
    discovery: object, authorities: tuple[object, ...], seed: object, rediscovered: object,
) -> None:
    """Record one indirect-target rediscovery for the ambient traversal."""
    traversal = _AMBIENT_DEPENDENCY_TRAVERSAL_8616.get()
    if traversal is not None:
        traversal.indirect_rediscoveries[_indirect_rediscovery_key_8616(discovery, authorities)] = (
            discovery, authorities, seed, rediscovered,
        )


@cython.ccall
def traversal_feasibility_crossing_8616(
    caller: object, callsite_addr: cython.longlong, callee_artifact: object,
) -> object | None:
    """Return the feasibility crossing the ambient traversal settled for one CALL.

    ``None`` means no traversal is ambient, or this caller, CALL and callee were
    not crossed in it: the caller simulates. The entry retains ``caller`` and
    ``callee_artifact`` beside the key; the invocation-domain owner compares
    them before it reads anything else.
    """
    traversal = _AMBIENT_DEPENDENCY_TRAVERSAL_8616.get()
    if traversal is None:
        return None
    return traversal.feasibility_crossings.get((id(caller), callsite_addr, id(callee_artifact)))


@cython.ccall
def settle_feasibility_crossing_8616(
    caller: object, callsite_addr: cython.longlong, callee_artifact: object, settled: object,
) -> None:
    """Record one applied feasibility crossing for the ambient traversal.

    ``settled`` must retain ``caller`` and ``callee_artifact`` so the key's
    identifiers cannot be recycled while the traversal lives.
    """
    traversal = _AMBIENT_DEPENDENCY_TRAVERSAL_8616.get()
    if traversal is not None:
        traversal.feasibility_crossings[(id(caller), callsite_addr, id(callee_artifact))] = settled


@cython.ccall
def traversal_censused_leaf_callee_8616(boundary: object) -> object | None:
    """Return the byte census the ambient traversal settled for one imported boundary.

    ``None`` means no traversal is ambient, or a universal leaf with this
    imported boundary was not censused in it: the caller derives its bytes.
    """
    traversal = _AMBIENT_DEPENDENCY_TRAVERSAL_8616.get()
    if traversal is None:
        return None
    return traversal.censused_leaf_callees.get(id(boundary))


@cython.ccall
def settle_censused_leaf_callee_8616(boundary: object, settled: object) -> None:
    """Record one derived byte census of a universal leaf for the ambient traversal.

    ``settled`` must retain ``boundary`` so the key's identifier cannot be
    recycled while the traversal lives.
    """
    traversal = _AMBIENT_DEPENDENCY_TRAVERSAL_8616.get()
    if traversal is not None:
        traversal.censused_leaf_callees[id(boundary)] = settled


@cython.ccall
def _validate_request_work_limit_8616(value: object, name: object) -> None:
    """Reject noninteger or nonpositive explicitly configured work allowances."""
    if value is not None:
        if type(value) is not int:
            raise TypeError(f"{name} must be an integer")
        if value <= 0:
            raise ValueError(f"{name} must be positive")


@contextmanager
def segment_call_dependency_traversal_scope_8616(
    *, census_work_limit: int | None = None, selector_batch_work_limit: int | None = None,
    inherit_existing_limits: cython.bint = False,
) -> Generator[SegmentCallDependencyTraversal8616]:
    """Reuse the ambient bounded traversal, or open one fresh bounded scope.

    Sibling modules (``segment_effect_closure``) enter this scope so nested
    ``complete`` revalidation shares one memoized budget instead of opening a
    fresh dependency walk per supplied proof. This scope is internal to one
    synchronous validation snapshot: retained state mappings must not be
    mutated while it is active. Cached verdicts never survive that request.
    An in-progress revisit is cyclic evidence and the active-set refuses it.
    An outer request may configure its work allowance explicitly. Nested scopes
    inherit it unchanged; a conflicting explicit allowance raises rather than
    resetting the ledger. A request entry point may opt to inherit an existing
    allowance instead of applying its root defaults; no ambient limit changes.
    Deadlines and local proof limits remain independent.
    """
    ambient: object
    _validate_request_work_limit_8616(census_work_limit, "census_work_limit")
    _validate_request_work_limit_8616(selector_batch_work_limit, "selector_batch_work_limit")
    ambient = _AMBIENT_DEPENDENCY_TRAVERSAL_8616.get()
    if ambient is not None:
        if (not inherit_existing_limits and census_work_limit is not None
                and operator.ne(census_work_limit, ambient.census_work_limit)):
            raise ValueError("census_work_limit differs from the ambient request")
        if (not inherit_existing_limits and selector_batch_work_limit is not None
                and operator.ne(selector_batch_work_limit, ambient.selector_batch_work_limit)):
            raise ValueError("selector_batch_work_limit differs from the ambient request")
        yield ambient
        return
    traversal = (SegmentCallDependencyTraversal8616() if census_work_limit is None
                 else SegmentCallDependencyTraversal8616(census_work_limit=census_work_limit))
    if selector_batch_work_limit is not None:
        traversal.selector_batch_work_limit = selector_batch_work_limit
    token = _AMBIENT_DEPENDENCY_TRAVERSAL_8616.set(traversal)
    try:
        yield traversal
    finally:
        _AMBIENT_DEPENDENCY_TRAVERSAL_8616.reset(token)


@contextmanager
def segment_call_deadline_scope_8616(project: object, deadline: cython.double) -> Generator[None]:
    """Bound nested census/import work, restoring the enclosing operation cap.

    The request's original deadline and charged work are never reset. A
    tighter project deadline also constrains census loops, while the same
    temporary cap reaches native imports through the ordinary project scope.
    """
    active: object
    parent: object
    from .direct_evidence_deadline import (
        active_direct_evidence_deadline_8616,
        direct_evidence_deadline_scope_8616,
    )

    with segment_call_dependency_traversal_scope_8616() as traversal:
        previous = traversal.census_local_deadline
        parent = traversal.effective_census_deadline_8616
        limit = deadline if parent is None else min(deadline, parent)
        with direct_evidence_deadline_scope_8616(project, limit):
            active = active_direct_evidence_deadline_8616(project)
            assert active is not None
            traversal.census_local_deadline = active
            try:
                yield
            finally:
                traversal.census_local_deadline = previous


@contextmanager
def declared_entry_dependency_traversal_scope_8616() -> Generator[SegmentCallDependencyTraversal8616]:
    """Bound one declared-entry proof or replay, without renewing an outer request.

    This request includes selector induction and independent record/CFG seals.
    Its measured structural allowance is separate from universal proof defaults;
    both preparation and later fresh consumers use the same resource policy.
    No admission or cached proof survives the context.
    """
    with segment_call_dependency_traversal_scope_8616(
        census_work_limit=128000, selector_batch_work_limit=25000, inherit_existing_limits=True,
    ) as traversal:
        deadline = time.monotonic() + 50.0
        traversal.census_deadline = (deadline if traversal.census_deadline is None
                                     else min(deadline, traversal.census_deadline))
        yield traversal


@dataclasses.dataclass(frozen=True, )
class SegmentCallPreservationResult8616:
    """Retain exact direct or scoped-register evidence of preserved segment identities."""

    caller: IRBoundaryCoverageResult8616
    callee: SegmentEffectClosureResult8616
    index: DecodedDirectCallsiteIndex8616
    callsite_addr: cython.longlong
    failure: SegmentCallPreservationFailure8616 | None
    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    # The consumed source-bound invocation premise the Semantics-owned
    # target binding retained when the all-fetch-selector window could not
    # prove this call's target — bound to the exact caller block, project,
    # callsite and target it discharged. ``None`` when the unconditional
    # window bound sufficed, so a supplied-but-unused premise leaves no
    # residue. Every revalidation replays this premise under the current
    # source authority instead of trusting the stored verdict.
    invocation: Real16CallInvocation8616 | None = None
    invocation_scope: Real16InvocationDomain8616 | None = None
    indirect_target: ScopedNearRegisterTarget8616 | ScopedNearMemoryTarget8616 | None = None

    @property
    def register_target(self) -> ScopedNearRegisterTarget8616 | None:
        """Expose the register operand only for native register calls."""
        return self.indirect_target if isinstance(self.indirect_target, ScopedNearRegisterTarget8616) else None

    @property
    def required_scope(self) -> Real16InvocationDomain8616 | None:
        """Return the entry scope a consumer must authenticate, or ``None``.

        Conditional evidence names exactly one required entry provenance:
        the explicitly retained ``invocation_scope`` wins; otherwise the
        source-bound premise the consumed target binding retained. A
        ``None`` result is universal evidence any scope may consume.
        """
        required: object
        required = self.invocation_scope
        if required is None and self.invocation is not None:
            required = self.invocation.premise
        return required

    @property
    def complete(self) -> cython.bint:
        """Require closed accounting and still-bound caller/callee evidence.

        Revalidation recomputes the same proof from retained inputs under one
        bounded traversal, so a retained result never acts as a mutable or
        incomplete certificate and cyclic evidence cannot recurse unchecked.
        When an enclosing evaluation is active the ambient traversal is
        reused, so nested ``complete`` revalidation shares its memoized
        verdicts and budgets instead of re-crawling the dependency graph.
        """
        return self.complete_for(None)

    def complete_for(self, invocation_scope: Real16InvocationDomain8616 | None) -> cython.bint:
        """Revalidate only within the retained authenticated invocation domain."""
        with segment_call_dependency_traversal_scope_8616() as traversal:
            return _scoped_preservation_failure_8616(self, invocation_scope, traversal) is None

    @property
    def preserved_registers(self) -> object:
        """Project only exact identities shared by entry and every return exit.

        For an admitted non-leaf callee these exits already carry the
        identities the bound nested-call proofs retained, so the projection
        composes without claiming anything about non-returning paths.
        """
        return self.preserved_registers_for(None)

    def preserved_registers_for(
        self, invocation_scope: Real16InvocationDomain8616 | None,
    ) -> tuple[str, ...]:
        """Project identities only for an authenticated consuming scope."""
        return self.checked_preserved_registers_for(invocation_scope) or ()

    def checked_preserved_registers_for(
        self, invocation_scope: Real16InvocationDomain8616 | None,
    ) -> tuple[str, ...] | None:
        """Authenticate once and distinguish refusal from an empty projection."""
        if not self.complete_for(invocation_scope):
            return None
        state = self.callee.state
        head = self.callee.coverage.artifact.function_addr
        exits = cast(tuple[int, ...], self.callee.return_block_addrs)
        preserved: list[str] = []
        for register in SEGMENT_REGISTERS:
            entry = state.state_at_block_entry(head, register)
            if entry is None or entry.origin is not SegmentOrigin.PROVEN or entry.source is None:
                continue
            if all(
                (exit_state := state.state_at_block_exit(address, register)) is not None
                and exit_state.origin is SegmentOrigin.PROVEN
                and operator.eq(exit_state.source, entry.source)
                for address in exits
            ):
                preserved.append(register)
        return tuple(preserved)


def _census_surface_8616(
    closure: SegmentEffectClosureResult8616,
) -> IRFunctionArtifact | SegmentCallPreservationFailure8616:
    """Return the closure's caller artifact, or refuse malformed retained fields.

    Forged field types on a retained closure fail closed here instead of
    surfacing as attribute errors deeper in the census walk.
    """
    from .segment_state import SegmentStateArtifact

    if (
        type(closure.coverage) is not IRBoundaryCoverageResult8616
        or type(closure.state) is not SegmentStateArtifact
        or not isinstance(closure.coverage.artifact, IRFunctionArtifact)
    ):
        return SegmentCallPreservationFailure8616.DEPENDENCY_STALE
    census = closure.callsite_addrs
    supplied = closure.state.call_preservations
    if closure.coverage.boundary is None or not isinstance(closure.state.probe_call_retentions, Mapping):
        return SegmentCallPreservationFailure8616.DEPENDENCY_STALE
    if type(census) is not tuple or type(supplied) is not tuple:
        return SegmentCallPreservationFailure8616.DEPENDENCY_STALE
    if (len(census) > _SEGMENT_CALL_DEPENDENCY_MAX_PROOFS_8616
            or len(supplied) > _SEGMENT_CALL_DEPENDENCY_MAX_PROOFS_8616):
        return SegmentCallPreservationFailure8616.DEPENDENCY_BUDGET_EXHAUSTED
    if any(type(site) is not int for site in iter(census)):
        return SegmentCallPreservationFailure8616.DEPENDENCY_STALE
    return closure.coverage.artifact


@cython.ccall
def _supplied_proof_bound_8616(
    proof: object,
    artifact: IRFunctionArtifact,
    census_set: frozenset[int],
) -> TypeGuard[SegmentCallPreservationResult8616]:
    """Accept only a typed result bound to this artifact inside the census."""
    return (
        type(proof) is SegmentCallPreservationResult8616
        and type(proof.callsite_addr) is int
        and type(proof.caller) is IRBoundaryCoverageResult8616
        and type(proof.index) is DecodedDirectCallsiteIndex8616
        and proof.caller.artifact is artifact
        and proof.callsite_addr in census_set
    )


@cython.ccall
def _scoped_preservation_failure_8616(
    result: SegmentCallPreservationResult8616,
    invocation_scope: Real16InvocationDomain8616 | None,
    traversal: SegmentCallDependencyTraversal8616,
) -> SegmentCallPreservationFailure8616 | None:
    """Keep scope authentication and the precise bounded revalidation refusal.

    A boolean completeness projection loses cycle, budget and binding failures.
    Both public completeness and dependency traversal consume this typed result
    so authenticating a premise never collapses another refusal into staleness.
    """
    required: object
    from .real16_invocation_domain import same_real16_entry_scope_8616

    required = result.required_scope
    if required is not None and not same_real16_entry_scope_8616(invocation_scope, required):
        return SegmentCallPreservationFailure8616.DEPENDENCY_STALE
    return _preservation_result_failure_8616(result, traversal)[0]


@cython.ccall
def _dependency_census_failure_8616(
    closure: SegmentEffectClosureResult8616,
    traversal: SegmentCallDependencyTraversal8616,
    probe_sites: frozenset[int],
    artifact: IRFunctionArtifact,
) -> SegmentCallPreservationFailure8616 | None:
    """Reconcile one callee's recorded call census with native-bound proofs.

    Every CALL site in the retained census must be covered by exactly one
    supplied proof bound to the identical caller artifact; supplied proofs at
    foreign artifacts, foreign types, or sites outside the census are stale.
    """
    from .real16_invocation_domain import Real16InvocationDomain8616

    scope = closure.state.invocation_scope
    if scope is not None and type(scope) is not Real16InvocationDomain8616:
        return SegmentCallPreservationFailure8616.DEPENDENCY_STALE
    census = cast(tuple[int, ...], closure.callsite_addrs)
    census_set = frozenset(census)
    by_site: dict[cython.longlong, list[SegmentCallPreservationResult8616]] = {}
    for proof in closure.state.call_preservations:
        if not _supplied_proof_bound_8616(proof, artifact, census_set):
            return SegmentCallPreservationFailure8616.DEPENDENCY_STALE
        by_site.setdefault(proof.callsite_addr, []).append(proof)
    if probe_sites.intersection(by_site):
        return SegmentCallPreservationFailure8616.DEPENDENCY_AMBIGUOUS
    ordinary_sites = [site for site in census if site not in probe_sites]
    for site in ordinary_sites:
        bound = by_site.get(site)
        if bound is None:
            return SegmentCallPreservationFailure8616.DEPENDENCY_MISSING
        if len(bound) != 1:
            return SegmentCallPreservationFailure8616.DEPENDENCY_AMBIGUOUS
    for site in ordinary_sites:
        verdict = _scoped_preservation_failure_8616(
            by_site[site][0], scope, traversal,
        )
        if verdict is not None:
            return verdict
    return None


@cython.ccall
def _dependency_closure_failure_8616(
    closure: SegmentEffectClosureResult8616,
    traversal: SegmentCallDependencyTraversal8616,
    indirect_target: ScopedNearRegisterTarget8616 | ScopedNearMemoryTarget8616 | None,
) -> SegmentCallPreservationFailure8616 | None:
    """Prove one non-leaf callee's call census carries bound complete evidence.

    Cycles, missing coverage and exhausted budgets are typed refusals, never
    recursion errors or silent passes.
    """
    if len(closure.state.probe_call_retentions) > _SEGMENT_CALL_DEPENDENCY_MAX_PROOFS_8616:
        return SegmentCallPreservationFailure8616.DEPENDENCY_BUDGET_EXHAUSTED
    probe_sites = frozenset(closure.state.probe_call_retentions)
    if probe_sites:
        from .real16_nested_return import probe_dependencies_current_8616

        if (not isinstance(indirect_target, (ScopedNearRegisterTarget8616, ScopedNearMemoryTarget8616))
                or not probe_dependencies_current_8616(closure, indirect_target.selector)):
            return SegmentCallPreservationFailure8616.DEPENDENCY_MISSING
    identity = id(closure)
    if identity in traversal.closure_verdicts:
        return traversal.closure_verdicts[identity]
    if identity in traversal.active_closures:
        return SegmentCallPreservationFailure8616.DEPENDENCY_CYCLE
    if (
        traversal.remaining_closures <= 0
        or len(traversal.active_closures) >= _SEGMENT_CALL_DEPENDENCY_MAX_DEPTH_8616
    ):
        return SegmentCallPreservationFailure8616.DEPENDENCY_BUDGET_EXHAUSTED
    traversal.remaining_closures -= 1
    traversal.active_closures.add(identity)
    try:
        verdict = _dependency_census_failure_8616(closure, traversal, probe_sites, closure.coverage.artifact)
    finally:
        traversal.active_closures.discard(identity)
    traversal.closure_verdicts[identity] = verdict
    return verdict


def _preservation_result_verdict_8616(
    result: SegmentCallPreservationResult8616,
    traversal: SegmentCallDependencyTraversal8616,
    offered: Real16InvocationDomain8616 | None = None,
) -> tuple[SegmentCallPreservationFailure8616 | None, Real16CallInvocation8616 | None]:
    """Recompute one proof's retained accounting and evidence verdict.

    ``offered`` carries a source-bound invocation domain only on the initial
    evaluation, before the consumed consumption record exists; revalidation
    always re-offers the retained invocation's own premise, so a proof that
    discharged its selector window through a premise replays that premise
    under the current source authority on every read.
    """
    expected: object
    if result.failure is not None:
        if type(result.failure) is not SegmentCallPreservationFailure8616:
            return SegmentCallPreservationFailure8616.DEPENDENCY_STALE, None
        if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
            import sys as _sys
            print(f"[presv-dbg] site={result.callsite_addr:#x} STORED failure={result.failure}", file=_sys.stderr, flush=True)
        return result.failure, None
    counts = (result.raw_fact_count, result.normalized_fact_count,
              result.classified_fact_count, result.materialized_count, result.failure_count)
    if counts != (1, 1, 1, 1, 0) or any(type(count) is not int for count in iter(counts)):
        return SegmentCallPreservationFailure8616.ACCOUNTING_INCOMPLETE, None
    expected = result.invocation
    if expected is not None:
        # Deferred for the same package initialization-order reason as the
        # binding owner: the invocation-domain module imports this module.
        from .real16_invocation_domain import Real16CallInvocation8616

        if type(expected) is not Real16CallInvocation8616:
            return SegmentCallPreservationFailure8616.DEPENDENCY_STALE, None
    return _preservation_failure_8616(
        result.caller,
        result.callee,
        result.index,
        result.callsite_addr,
        traversal,
        invocation=result.invocation_scope or (expected.premise if expected is not None else offered),
        expected=expected,
        indirect_target=result.indirect_target,
    )


@cython.ccall
def _preservation_result_failure_8616(
    result: SegmentCallPreservationResult8616,
    traversal: SegmentCallDependencyTraversal8616,
    offered: Real16InvocationDomain8616 | None = None,
) -> tuple[SegmentCallPreservationFailure8616 | None, Real16CallInvocation8616 | None]:
    """Revalidate one bound dependency proof inside the bounded traversal.

    Returns the typed failure (``None`` on a bound verdict) plus the
    invocation consumption record the target binding retained this run.
    ``offered`` is only meaningful on the first evaluation of a fresh
    candidate, whose ``invocation`` field is still empty; once a consumed
    premise is retained it becomes the sole revalidation authority and any
    later divergence is a stale-evidence refusal, not an override.
    """
    if type(result) is not SegmentCallPreservationResult8616:
        return SegmentCallPreservationFailure8616.DEPENDENCY_STALE, None
    from .segment_effect_closure import SegmentEffectClosureResult8616

    if type(result.callee) is not SegmentEffectClosureResult8616:
        return SegmentCallPreservationFailure8616.DEPENDENCY_STALE, None
    identity = id(result)
    if identity in traversal.proof_verdicts:
        _, _memo = traversal.proof_verdicts[identity]
        if __debug__ and _memo[0] is not None and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
            import sys as _sys
            print(f"[presv-dbg] site={result.callsite_addr:#x} MEMO failure={_memo[0]}", file=_sys.stderr, flush=True)
        return _memo
    if identity in traversal.active_proofs:
        if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
            import sys as _sys
            print(f"[presv-dbg] site={result.callsite_addr:#x} refuse CYCLE", file=_sys.stderr, flush=True)
        return SegmentCallPreservationFailure8616.DEPENDENCY_CYCLE, None
    if traversal.remaining_proofs <= 0:
        if __debug__ and __import__("os").environ.get("INERTIA_DEBUG_TIMING"):
            import sys as _sys
            print(f"[presv-dbg] site={result.callsite_addr:#x} refuse BUDGET remaining={traversal.remaining_proofs}", file=_sys.stderr, flush=True)
        return SegmentCallPreservationFailure8616.DEPENDENCY_BUDGET_EXHAUSTED, None
    traversal.remaining_proofs -= 1
    traversal.active_proofs.add(identity)
    try:
        verdict = _preservation_result_verdict_8616(result, traversal, offered)
    finally:
        traversal.active_proofs.discard(identity)
    traversal.proof_verdicts[identity] = (result, verdict)
    return verdict


def _call_entry_8616(
    caller: IRBoundaryCoverageResult8616,
    callee: SegmentEffectClosureResult8616,
    index: DecodedDirectCallsiteIndex8616,
    site: cython.longlong,
) -> DecodedDirectCallsite8616 | None:
    """Require one exact indexed near-call coordinate in the caller boundary."""
    target = callee.coverage.artifact.function_addr
    entries = tuple(
        entry for entry in builtins.iter(index.for_target(target))
        if operator.eq(entry.caller_start, caller.artifact.function_addr)
        and operator.eq(entry.callsite_addr, site) and operator.eq(entry.target_addr, target)
        and not entry.is_far
    )
    if len(entries) != 1:
        return None
    entry = entries[0]
    if not isinstance(entry.instructions, Sequence):
        return None
    if type(entry.instruction_index) is not int or not 0 <= entry.instruction_index < len(entry.instructions):
        return None
    instruction = cast(_DecodedInstructionSurface8616, entry.instructions[entry.instruction_index])
    try:
        address = instruction.address
    except AttributeError:
        return None
    return entry if type(address) is int and address == site else None


def _caller_call_instruction_8616(
    caller: IRBoundaryCoverageResult8616,
    site: cython.longlong,
) -> tuple[IRBlock, IRInstr] | None:
    """Return the unique CALL instruction and its owning block at ``site``."""
    calls = tuple(
        (block, instruction)
        for block in iter(caller.artifact.blocks)
        for instruction in iter(block.instrs)
        if instruction.op == "CALL" and operator.eq(instruction.addr, site)
    )
    return calls[0] if len(calls) == 1 else None


@cython.ccall
def _consumed_invocation_match_8616(
    fresh: object,
    expected: Real16CallInvocation8616,
) -> cython.bint:
    """Require the replayed consumption to bind the identical retained use.

    The premise, project, and block bind by object identity; the callsite
    and target bind by exact coordinate. Any divergence means the retained
    consumption record no longer describes what the current source
    authority can prove — a stale-evidence refusal, not a near miss.
    """
    from .real16_invocation_domain import Real16CallInvocation8616

    return (
        fresh is not None
        and type(fresh) is Real16CallInvocation8616
        and fresh.premise is expected.premise
        and operator.eq(fresh.callsite_addr, expected.callsite_addr)
        and operator.eq(fresh.target_addr, expected.target_addr)
        and fresh.project is expected.project
        and fresh.block is expected.block
    )


@cython.ccall
def _constant_call_target_failure_8616(
    target: IRValue,
    callee_addr: cython.longlong,
    expected: object,
) -> SegmentCallPreservationFailure8616 | None:
    """A constant target binds exactly and cannot consume invocation evidence."""
    if expected is not None:
        return SegmentCallPreservationFailure8616.DEPENDENCY_STALE
    if type(target.const) is not int or operator.ne(target.const, callee_addr):
        return SegmentCallPreservationFailure8616.TARGET_MISMATCH
    return None


@cython.ccall
def _call_target_failure_8616(
    caller: IRBoundaryCoverageResult8616,
    callee_addr: cython.longlong,
    entry: DecodedDirectCallsite8616,
    site: cython.longlong,
    *,
    invocation: Real16InvocationDomain8616 | None = None,
    expected: Real16CallInvocation8616 | None = None,
) -> tuple[
    SegmentCallPreservationFailure8616 | None,
    Real16CallInvocation8616 | None,
]:
    """Bind the exact IR call operand to the proven full-width callee address.

    A CONST operand binds only by exact full-width callee equality; any
    symbolic operand must complete the Semantics-owned direct-near binding
    against the decoded entry's native instruction evidence. ``invocation``
    is an optional source-bound premise the binding may consume only to
    discharge the selector-window obligation for this exact callsite;
    ``expected`` is the consumption record retained by a prior evaluation —
    when present it must bind this identical site, target, project and
    block, and the replayed binding must reproduce it exactly.
    Returns the typed failure plus the invocation consumption record the
    binding retained (``None`` when the unconditional window bound
    sufficed or a CONST operand needed no premise).
    """
    if expected is not None:
        from .real16_invocation_domain import Real16CallInvocation8616

        if (
            type(expected) is not Real16CallInvocation8616
            or operator.ne(expected.callsite_addr, site)
            or operator.ne(expected.target_addr, callee_addr)
            or expected.project is not caller.boundary.project
        ):
            return SegmentCallPreservationFailure8616.DEPENDENCY_STALE, None
    call_pair = _caller_call_instruction_8616(caller, site)
    if call_pair is None:
        return SegmentCallPreservationFailure8616.CALLSITE_UNPROVEN, None
    block, call = call_pair
    if expected is not None and expected.block is not block:
        return SegmentCallPreservationFailure8616.DEPENDENCY_STALE, None
    target = call.args[0] if call.args else None
    if not isinstance(target, IRValue):
        return SegmentCallPreservationFailure8616.TARGET_MISMATCH, None
    if target.space is MemSpace.CONST:
        return _constant_call_target_failure_8616(target, callee_addr, expected), None
    # Defer the Semantics binding owner until proof time: the ir package
    # imports this module through segment_state before the parent package
    # finishes initializing the semantics package, so a module-level edge
    # would make ir initialization depend on semantics import order.
    from inertia.semantics.direct_near_call_target_binding import (
        prove_direct_near_call_target_binding_from_decoded_8616,
    )

    binding = prove_direct_near_call_target_binding_from_decoded_8616(
        caller.boundary.project,
        block=block,
        instruction=call,
        decoded=entry,
        invocation=invocation,
    )
    if (
        not binding.complete
        or operator.ne(binding.callsite_addr, site)
        or operator.ne(binding.target_addr, callee_addr)
    ):
        return SegmentCallPreservationFailure8616.TARGET_MISMATCH, None
    consumed = binding.invocation
    if expected is not None and not _consumed_invocation_match_8616(
        consumed, expected,
    ):
        return SegmentCallPreservationFailure8616.DEPENDENCY_STALE, None
    return None, consumed


@cython.ccall
def _callee_complete_in_scope_8616(
    caller: IRBoundaryCoverageResult8616,
    callee: SegmentEffectClosureResult8616,
    site: cython.longlong,
    invocation: Real16InvocationDomain8616 | None,
) -> cython.bint:
    """Require authenticated cross-call transport before using scoped effects."""
    from .real16_invocation_domain import Real16InvocationDomain8616, real16_scope_crosses_call_8616

    scope = callee.state.invocation_scope
    if scope is not None and (
        type(scope) is not Real16InvocationDomain8616 or not real16_scope_crosses_call_8616(invocation, scope, caller, site)
    ):
        return False
    return callee.complete_for(scope)


def _indirect_target_failure_8616(
    caller: IRBoundaryCoverageResult8616,
    callee: SegmentEffectClosureResult8616,
    site: int,
    invocation: Real16InvocationDomain8616 | None,
    target: ScopedNearRegisterTarget8616 | ScopedNearMemoryTarget8616,
) -> SegmentCallPreservationFailure8616 | None:
    """Authenticate a native indirect operand against this exact call row and body."""
    from .real16_invocation_domain import (
        DeclaredFunctionEntryLink8616,
        Real16CallChainLink8616,
        Real16InvocationDomain8616,
        same_real16_entry_scope_8616,
    )

    if type(target) not in (ScopedNearRegisterTarget8616, ScopedNearMemoryTarget8616) or invocation is None:
        return SegmentCallPreservationFailure8616.CALLSITE_UNPROVEN
    scope = target.scope
    if type(scope) is not Real16InvocationDomain8616:
        return SegmentCallPreservationFailure8616.CALLSITE_UNPROVEN
    chain = scope.chain
    if type(chain) is Real16CallChainLink8616:
        artifact, boundary = chain.callee_artifact, chain.callee_boundary
    elif type(chain) is DeclaredFunctionEntryLink8616:
        artifact, boundary = chain.artifact, chain.boundary
    else:
        return SegmentCallPreservationFailure8616.CALLSITE_UNPROVEN
    if artifact is not caller.artifact or boundary is not caller.boundary or scope.project is not caller.boundary.project:
        return SegmentCallPreservationFailure8616.CALLSITE_UNPROVEN
    row = _caller_call_instruction_8616(caller, site)
    if (
        target.callsite_addr != site
        or row is None
        or row[0].addr not in cast(tuple[int, ...], scope.path_block_addrs)
        or not same_real16_entry_scope_8616(invocation, scope)
        or not target.complete_for(scope)
    ):
        return SegmentCallPreservationFailure8616.CALLSITE_UNPROVEN
    if target.target_addr != callee.coverage.artifact.function_addr:
        return SegmentCallPreservationFailure8616.TARGET_MISMATCH
    return None


def _preservation_debug_8616(site: int, stage: str, failure: SegmentCallPreservationFailure8616) -> None:
    """Expose the failed preservation check and its typed reason when tracing."""
    if __debug__ and os.environ.get("INERTIA_DEBUG_TIMING"):
        print(f"[presv-dbg] site={site:#x} refuse {stage}={failure}", file=sys.stderr, flush=True)


def _closure_admission_failure_8616(
    caller: IRBoundaryCoverageResult8616,
    callee: SegmentEffectClosureResult8616,
    site: int,
    traversal: SegmentCallDependencyTraversal8616,
    invocation: Real16InvocationDomain8616 | None,
    indirect_target: ScopedNearRegisterTarget8616 | ScopedNearMemoryTarget8616 | None,
) -> SegmentCallPreservationFailure8616 | None:
    """Check closure ownership and supplied dependencies before replaying local coverage."""
    if not caller.complete_for(invocation):
        failure = SegmentCallPreservationFailure8616.COVERAGE_INCOMPLETE
        _preservation_debug_8616(site, "caller.complete_for", failure)
        return failure
    surface = _census_surface_8616(callee)
    if isinstance(surface, SegmentCallPreservationFailure8616):
        _preservation_debug_8616(site, "census_surface", surface)
        return surface
    caller_boundary = caller.boundary
    callee_boundary = callee.coverage.boundary
    if caller_boundary is None or callee_boundary is None or caller_boundary.project is not callee_boundary.project:
        failure = SegmentCallPreservationFailure8616.PROJECT_MISMATCH
        _preservation_debug_8616(site, "project_mismatch", failure)
        return failure
    if callee.callsite_addrs:
        dependency = _dependency_closure_failure_8616(callee, traversal, indirect_target)
        if dependency is not None:
            _preservation_debug_8616(site, "dep_closure", dependency)
            return dependency
    if not _callee_complete_in_scope_8616(caller, callee, site, invocation):
        failure = SegmentCallPreservationFailure8616.COVERAGE_INCOMPLETE
        _preservation_debug_8616(site, "callee_complete_in_scope", failure)
        return failure
    return None


@cython.ccall
def _preservation_failure_8616(
    caller: IRBoundaryCoverageResult8616,
    callee: SegmentEffectClosureResult8616,
    index: DecodedDirectCallsiteIndex8616,
    site: cython.longlong,
    traversal: SegmentCallDependencyTraversal8616,
    *,
    invocation: Real16InvocationDomain8616 | None = None,
    expected: Real16CallInvocation8616 | None = None,
    indirect_target: ScopedNearRegisterTarget8616 | ScopedNearMemoryTarget8616 | None = None,
) -> tuple[SegmentCallPreservationFailure8616 | None, Real16CallInvocation8616 | None]:
    """Validate caller coverage, dependency closure and exact target binding.

    The callee's local closure evidence is consulted only after its recorded
    call census is reconciled, so dependency violations report their precise
    reason instead of a generic coverage refusal. The stored census is never
    trusted alone: admission still requires ``callee.complete``, which
    recomputes the real call census from the artifact, so a shrunken or
    invented ``callsite_addrs`` cannot bypass dependency validation.
    ``invocation`` is an optional source-bound premise offered to the
    target-binding stage; ``expected`` is the consumption record a retained
    proof must reproduce. Returns the typed failure plus the consumed
    invocation record so the caller can retain it as bound evidence.
    """
    failure = _closure_admission_failure_8616(caller, callee, site, traversal, invocation, indirect_target)
    if failure is not None:
        return failure, None
    if indirect_target is not None:
        if expected is not None:
            return SegmentCallPreservationFailure8616.DEPENDENCY_STALE, None
        return _indirect_target_failure_8616(caller, callee, site, invocation, indirect_target), None
    if not index.stats.closed or index.stats.failure_count:
        _preservation_debug_8616(site, "index", SegmentCallPreservationFailure8616.INDEX_INCOMPLETE)
        return SegmentCallPreservationFailure8616.INDEX_INCOMPLETE, None
    if type(site) is not int:
        return SegmentCallPreservationFailure8616.CALLSITE_UNPROVEN, None
    entry = _call_entry_8616(caller, callee, index, site)
    if entry is None:
        _preservation_debug_8616(site, "call_entry", SegmentCallPreservationFailure8616.CALLSITE_UNPROVEN)
        return SegmentCallPreservationFailure8616.CALLSITE_UNPROVEN, None
    callee_addr = callee.coverage.artifact.function_addr
    return _call_target_failure_8616(
        caller, callee_addr, entry, site,
        invocation=invocation, expected=expected,
    )


@cython.ccall
def prove_segment_call_preservation_8616(
    caller: IRBoundaryCoverageResult8616,
    callee: SegmentEffectClosureResult8616,
    index: DecodedDirectCallsiteIndex8616,
    callsite_addr: cython.longlong,
    *,
    invocation: Real16InvocationDomain8616 | None = None,
    indirect_target: ScopedNearRegisterTarget8616 | ScopedNearMemoryTarget8616 | None = None,
) -> SegmentCallPreservationResult8616:
    """Produce a typed exact-call preservation proof or atomic refusal.

    The callee may itself make calls only when every recorded callsite in its
    acyclic dependency closure carries one bound complete proof; retained
    counts stay request-scoped and never claim unexamined callees.
    ``invocation`` is an optional source-bound caller-domain premise that the
    Semantics-owned target binding may consume only to discharge the
    selector-window obligation for this exact callsite; when consumed, the
    bound consumption record is retained on the result and replayed on every
    revalidation, so a conditional binding never escapes as an unconditional
    claim. An unused premise leaves no residue.
    """
    consumed: object
    failure: object
    candidate = SegmentCallPreservationResult8616(
        caller, callee, index, callsite_addr, None, 1, 1, 1, 1, 0,
        indirect_target=indirect_target,
    )
    with segment_call_dependency_traversal_scope_8616() as traversal:
        # Charge construction and subsequent revalidation to the same request.
        failure, consumed = _preservation_result_failure_8616(
            candidate, traversal, invocation,
        )
    accepted = int(failure is None)
    return replace(
        candidate, failure=failure, classified_fact_count=accepted,
        materialized_count=accepted, failure_count=1 - accepted,
        invocation=consumed if failure is None else None,
        invocation_scope=(invocation if failure is None and (
            consumed is not None or indirect_target is not None or (callee is not None and callee.state.invocation_scope is not None)
            or caller.scoped_view is not None
        ) else None),
    )
