# cython: language_level=3, infer_types=True
"""Layer: Validation.

Responsibility: transport a checked conditional entry without replaying during reporting.
The serialized receipt is diagnostic evidence, never authority to mint an IR scope.
Dynamic boundary: reads third-party angr/codegen attachments through getattr.
Owns canonical equivalence checking and validation diagnostics
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import operator
import os
import time
from enum import StrEnum
from typing import cast

import cython

from inertia.ir.core import IRFunctionArtifact
from inertia.ir.entry_projection_mode import EntryProjectionMode8616
from inertia.ir.near_call_jump_scope import NearCallJumpScope8616
from inertia.ir.real16_invocation_domain import (
    DeclaredFunctionEntryLink8616,
    Real16CallChainLink8616,
    Real16InvocationAssumption8616,
    Real16InvocationDomain8616,
    Real16InvocationKind8616,
)
from inertia.ir.scoped_function_ir_view import ScopedFunctionIRView8616
from inertia.ir.scoped_indirect_target_view import ScopedIndirectTargetView8616
from inertia.ir.segment_state import SegmentStateArtifact
from inertia.ir.source_graph_binding import canonical_source_graph_8616
from inertia.ir.ssa_function import SSAFunctionArtifact

_LOG_8616 = logging.getLogger(__name__)
#: ``INERTIA_DEBUG_SCOPED_PROJECTION=1`` times the two authentications of a premise (one line each).
_SCOPED_PROJECTION_DEBUG_8616: cython.bint = bool(os.environ.get("INERTIA_DEBUG_SCOPED_PROJECTION"))

def _log_scoped_8616(message: str, *parts: object) -> None:
    """Emit one scoped-authentication timing line when ``INERTIA_DEBUG_SCOPED_PROJECTION`` is set."""
    if _SCOPED_PROJECTION_DEBUG_8616:
        _LOG_8616.warning(message, *parts)


class EntryPremiseStatus8616(StrEnum):
    """Whether a collected scope supplies a checked conditional premise."""

    CONDITIONAL = 'conditional'
    REFUSED = 'refused'


class EntryPremiseAuthority8616(StrEnum):
    """Distinct authority retained by a conditional native-entry receipt."""

    NATIVE_NEAR_CALL = 'native_near_call'
    GUARDED_BOOT_CALL = 'guarded_boot_call'


class SourceBindingStatus8616(StrEnum):
    """How the codegen attachments bind to the state's source artifact."""

    RAW_IR = 'raw_ir'
    AUTHENTICATED_PROJECTION = 'authenticated_projection'
    REFUSED = 'refused'


@dataclasses.dataclass(frozen=True, )
class CodegenSourceBinding8616:
    """Typed result of binding the codegen attachments to one source artifact.

    ``view``, ``scope`` and ``mode`` name the scoped view, the consuming entry
    and the projection mode of the authentication that ran in this call; they
    are set only for ``AUTHENTICATED_PROJECTION`` and are never retained past it.
    """

    status: SourceBindingStatus8616
    view: object = None
    scope: object = None
    mode: object = None


_REFUSED_BINDING_8616 = CodegenSourceBinding8616(SourceBindingStatus8616.REFUSED)


@dataclasses.dataclass(frozen=True, )
class EntryPremiseReceipt8616:
    """Immutable canonical projection of one freshly authenticated scope."""

    status: EntryPremiseStatus8616
    payload_json: str
    digest: str

    def to_dict(self) -> dict[str, object]:
        """Serialize detached data; this operation performs no proof replay."""
        return {'status': self.status.value, 'payload': json.loads(self.payload_json), 'sha256': self.digest}


@cython.ccall
def _receipt(status: EntryPremiseStatus8616, payload: object) -> EntryPremiseReceipt8616:
    """Freeze deterministic projection bytes for comparison and cache identity."""
    encoded = json.dumps(payload, sort_keys=True, separators=(',', ':'))
    return EntryPremiseReceipt8616(status, encoded, hashlib.sha256(encoded.encode()).hexdigest())


@cython.ccall
def _codegen_source_bound_8616(
    project: object, codegen: object, state: SegmentStateArtifact,
) -> CodegenSourceBinding8616:
    """Bind native IR or its authenticated, private call-Semantics projection."""
    current: object
    current_ssa: object
    projection: object
    from inertia.semantics.call_stack_effect_pipeline import CallSemanticProjection8616

    # Current codegen attachments are the third-party boundary; owned contracts
    # below are inspected directly, never reconstructed from diagnostic JSON.
    current = getattr(codegen, '_inertia_vex_ir_artifact', None)
    projection = getattr(codegen, '_inertia_call_semantic_projection_8616', None)
    if current is state.source_artifact and projection is None:
        return CodegenSourceBinding8616(SourceBindingStatus8616.RAW_IR)
    if not isinstance(projection, CallSemanticProjection8616) or projection.scoped_input is None:
        return _REFUSED_BINDING_8616
    current_ssa = getattr(codegen, '_inertia_vex_ir_function_ssa', None)
    context = projection.scoped_input
    if not (
        isinstance(current, IRFunctionArtifact) and isinstance(current_ssa, SSAFunctionArtifact)
        and projection.source_ir is state.source_artifact
        and context.project is project
        and context.scope is (state.near_call_scope or state.invocation_scope)
        and context.view is state.scoped_view
        and projection.matches_codegen(current, current_ssa) and projection.complete
    ):
        return _REFUSED_BINDING_8616
    return CodegenSourceBinding8616(
        SourceBindingStatus8616.AUTHENTICATED_PROJECTION, context.view, context.scope, context.projection_mode,
    )


@cython.ccall
def _view_consumed_by_projection_8616(
    binding: CodegenSourceBinding8616, view: object, scope: object,
) -> cython.bint:
    """Return whether the projection's authentication already consumed this view under this entry.

    ``ScopedCallSemanticInput8616.authenticate`` consumed the same view object
    under the same consuming entry in this same call, and a control-only entry
    consumed it in the mode ``complete_for`` would repeat; that consume runs the
    view's own replay plus the coverage checks. A call-target entry consumed it
    in its wider mode, which is not the check ``complete_for`` makes, so that
    entry still replays the view here.
    """
    return bool(
        binding.status is SourceBindingStatus8616.AUTHENTICATED_PROJECTION
        and binding.view is view
        and binding.scope is scope
        and binding.mode is EntryProjectionMode8616.CONTROL_ONLY
    )


def _domain_payload_8616(scope: Real16InvocationDomain8616) -> dict[str, object]:
    """Retain the domain coordinates independently of their entry authority."""
    return {
        'kind': scope.kind.value, 'source_sha256': scope.source_sha256,
        'callsite_addr': scope.callsite_addr,
        'entry_segment': scope.entry_segment, 'entry_offset': scope.entry_offset,
        'stack_segment': scope.stack_segment, 'stack_offset': scope.stack_offset,
        'minimum_selector': scope.minimum_selector, 'maximum_selector': scope.maximum_selector,
        'path_block_addrs': list(cast(tuple[int, ...], scope.path_block_addrs)),
        'assumptions': [item.value for item in cast(tuple[Real16InvocationAssumption8616, ...], scope.assumptions)],
    }


def _guarded_boot_premise_8616(
    project: object, codegen: object, state: object, refused: EntryPremiseReceipt8616,
) -> EntryPremiseReceipt8616:
    """Require the actual boot edge and consumption of this exact guarded view."""
    from inertia.ir.declared_entry_pipeline import GuardedBootEntry8616

    entry = getattr(codegen, '_inertia_declared_entry_pipeline_8616', None)
    if not isinstance(state, SegmentStateArtifact) or state.near_call_scope is not None:
        return refused
    scope = state.invocation_scope
    if not isinstance(scope, Real16InvocationDomain8616) or scope.kind is not Real16InvocationKind8616.CALL_CHAINED:
        return refused
    if (type(entry) is not GuardedBootEntry8616 or entry.scope is not scope
            or entry.view is not state.scoped_view or entry.bundle.artifact is not state.source_artifact
            or not entry.source_current(project)):
        return refused
    link = scope.chain
    if (type(link) is not Real16CallChainLink8616
            or link.parent.kind is not Real16InvocationKind8616.RAW_BOOT_ENTRY_PATH
            or not scope.guarded_returns):
        return refused
    binding = _codegen_source_bound_8616(project, codegen, state)
    if binding.status is SourceBindingStatus8616.REFUSED:
        return refused
    if not _view_consumed_by_projection_8616(binding, entry.view, scope) and not entry.view.complete_for(scope):
        return refused
    return _receipt(EntryPremiseStatus8616.CONDITIONAL, {
        'authority': EntryPremiseAuthority8616.GUARDED_BOOT_CALL.value,
        'domain': _domain_payload_8616(scope),
        'boot': _domain_payload_8616(link.parent),
        'incoming': {'caller': entry.incoming.caller_start, 'callsite': entry.incoming.callsite_addr,
                     'target': entry.incoming.target_addr},
        'guarded_returns': [dataclasses.asdict(edge) for edge in scope.guarded_returns],
        'boundary': {'start': entry.view.boundary.addr, 'size': entry.view.boundary.size},
    })


@cython.ccall
def collect_entry_premise_8616(project: object, codegen: object) -> EntryPremiseReceipt8616 | None:
    """Authenticate attached scoped state once; never discover ambient declarations.

    A projection's authentication that consumed the scoped view under the
    consuming entry in this call is that one authentication: the view is not
    replayed again for it. Raw input, and every other binding, authenticates
    the view itself.
    """
    state: object
    # Codegen is the dynamic third-party AST boundary.
    state = getattr(codegen, '_inertia_segment_state_artifact', None)
    refused = _receipt(EntryPremiseStatus8616.REFUSED, {'reason': 'entry_scope_unbound'})
    from inertia.ir.declared_entry_pipeline import GuardedBootEntry8616

    if isinstance(getattr(codegen, '_inertia_declared_entry_pipeline_8616', None), GuardedBootEntry8616):
        return _guarded_boot_premise_8616(project, codegen, state, refused)
    if state is None:
        return None
    if not isinstance(state, SegmentStateArtifact):
        return refused
    if state.near_call_scope is not None:
        return _collect_near_call_premise_8616(project, codegen, state)
    return _collect_declared_premise_8616(project, codegen, state, refused)


def _collect_declared_premise_8616(
    project: object, codegen: object, state: SegmentStateArtifact, refused: EntryPremiseReceipt8616,
) -> EntryPremiseReceipt8616 | None:
    """Validate a declaration against the consumed projection or its native view."""
    scope = state.invocation_scope
    view = state.scoped_view
    if scope is None and view is None:
        return refused if not isinstance(state.summary, dict) or state.summary.get('scoped_view_bound') else None
    # A declared entry whose conditional indirect edge closed its surface
    # carries the indirect-target view; it reauthenticates the same way.
    if not isinstance(scope, Real16InvocationDomain8616) or not isinstance(
        view, (ScopedFunctionIRView8616, ScopedIndirectTargetView8616)
    ):
        return refused
    if scope.kind is not Real16InvocationKind8616.DECLARED_FUNCTION_ENTRY:
        # Other scoped authorities are not silently converted to unconditional evidence.
        return refused
    link = scope.chain
    if not isinstance(link, DeclaredFunctionEntryLink8616):
        return refused
    # Read the third-party codegen attachment at this dynamic boundary.
    if scope.project is not project or state.source_artifact is not link.artifact:
        return refused
    started = time.perf_counter()
    binding = _codegen_source_bound_8616(project, codegen, state)
    bound_at = time.perf_counter()
    closed = (
        binding.status is not SourceBindingStatus8616.REFUSED
        and view.source_artifact is link.artifact
        and (_view_consumed_by_projection_8616(binding, view, scope) or view.complete_for(scope))
    )
    _log_scoped_8616(
        "[entry-premise] declared function=%#x bound=%.3fs complete=%.3fs closed=%s",
        link.artifact.function_addr, bound_at - started, time.perf_counter() - bound_at, closed,
    )
    if not closed:
        return refused
    payload: dict[str, object] = {
        'declaration': link.admission.to_dict(),
        'domain': _domain_payload_8616(scope),
        'boundary': {'start': link.boundary.addr, 'size': link.boundary.size},
    }
    return _receipt(EntryPremiseStatus8616.CONDITIONAL, payload)


@cython.ccall
def _collect_near_call_premise_8616(
    project: object, codegen: object, state: SegmentStateArtifact,
) -> EntryPremiseReceipt8616:
    """Retain a native incoming-edge premise without claiming caller discharge.

    Raw input or a replayed private call-Semantics projection must retain
    the identical native source, scoped view and incoming-edge premise.
    """
    refused = _receipt(EntryPremiseStatus8616.REFUSED, {'reason': 'near_call_scope_unbound'})
    scope = state.near_call_scope
    view = state.scoped_view
    if (
        type(scope) is not NearCallJumpScope8616
        or state.invocation_scope is not None
        or type(view) is not ScopedFunctionIRView8616
        or scope.project is not project
        or state.source_artifact is not scope.artifact
    ):
        return refused
    if view.source_artifact is not scope.artifact or view.near_call_scope is not scope:
        return refused
    started = time.perf_counter()
    binding = _codegen_source_bound_8616(project, codegen, state)
    bound_at = time.perf_counter()
    closed = (
        binding.status is not SourceBindingStatus8616.REFUSED
        and (_view_consumed_by_projection_8616(binding, view, scope) or view.complete_for(scope))
    )
    _log_scoped_8616(
        "[entry-premise] near-call function=%#x bound=%.3fs complete=%.3fs closed=%s",
        scope.artifact.function_addr, bound_at - started, time.perf_counter() - bound_at, closed,
    )
    if not closed:
        return refused
    artifact = scope.artifact
    if not isinstance(artifact, IRFunctionArtifact):
        return refused
    source = canonical_source_graph_8616(artifact.function_addr, artifact.blocks)
    return _receipt(EntryPremiseStatus8616.CONDITIONAL, {
        'authority': EntryPremiseAuthority8616.NATIVE_NEAR_CALL.value,
        'near_call': scope.context.to_dict(),
        'call_encoding': scope.context.call_encoding.hex(),
        'source_sha256': hashlib.sha256(source.encode()).hexdigest(),
        'boundary': {'start': view.boundary.addr, 'size': view.boundary.size},
    })


@cython.ccall
def valid_entry_premise_projection_8616(value: object) -> cython.bint:
    """Detect damaged diagnostic receipts without treating JSON as proof authority."""
    payload: object
    if not isinstance(value, dict) or operator.ne(value.get('status'), EntryPremiseStatus8616.CONDITIONAL):
        return False
    payload = value.get('payload')
    if not isinstance(payload, dict):
        return False
    if operator.eq(payload.get('authority'), EntryPremiseAuthority8616.NATIVE_NEAR_CALL):
        if not isinstance(payload.get('near_call'), dict):
            return False
    elif operator.eq(payload.get('authority'), EntryPremiseAuthority8616.GUARDED_BOOT_CALL):
        if (not isinstance(payload.get('boot'), dict) or not isinstance(payload.get('domain'), dict)
                or not isinstance(payload.get('incoming'), dict) or not isinstance(payload.get('guarded_returns'), list)
                or not payload['guarded_returns']):
            return False
    elif not isinstance(payload.get('declaration'), dict):
        return False
    encoded = json.dumps(payload, sort_keys=True, separators=(',', ':'))
    return operator.eq(value.get('sha256'), hashlib.sha256(encoded.encode()).hexdigest())


@cython.ccall
def entry_premise_cache_identity_8616(codegen: object) -> object:
    """Project retained bindings cheaply; cache identity never authenticates them."""
    scope: object
    state: object
    view: object
    # Third-party codegen attachment boundary, not an owned contract.
    state = getattr(codegen, '_inertia_segment_state_artifact', None)
    if not isinstance(state, SegmentStateArtifact):
        return None
    if state.near_call_scope is not None:
        view = state.scoped_view
        return {
            'authority': EntryPremiseAuthority8616.NATIVE_NEAR_CALL.value,
            'scope': state.near_call_scope.to_dict(),
            'source_addr': state.source_artifact.function_addr if state.source_artifact else None,
            'view_bound': state.scoped_view is not None,
            'view_scope_bound': (
                isinstance(view, ScopedFunctionIRView8616)
                and view.near_call_scope is state.near_call_scope
            ),
            'source_bound': state.source_artifact is state.near_call_scope.artifact,
            'mixed_scope': state.invocation_scope is not None,
        }
    scope = state.invocation_scope
    view = state.scoped_view
    if scope is None and view is None:
        return None
    result: dict[str, object] = {
        'source_addr': state.source_artifact.function_addr if state.source_artifact else None,
        'view_bound': view is not None,
    }
    if scope is None:
        result['missing_scope'] = True
        return result
    result['domain'] = {
        'kind': scope.kind.value, 'source': scope.source_sha256,
        'entry': [scope.entry_segment, scope.entry_offset],
        'stack': [scope.stack_segment, scope.stack_offset],
        'callsite': scope.callsite_addr, 'range': [scope.minimum_selector, scope.maximum_selector],
        'failure': scope.failure.value if scope.failure else None,
        'path': list(scope.path_block_addrs),
    }
    if scope.kind is Real16InvocationKind8616.CALL_CHAINED:
        from inertia.ir.declared_entry_pipeline import GuardedBootEntry8616

        entry = getattr(codegen, '_inertia_declared_entry_pipeline_8616', None)
        result['authority'] = EntryPremiseAuthority8616.GUARDED_BOOT_CALL.value
        result['entry_bound'] = (type(entry) is GuardedBootEntry8616 and entry.scope is scope
                                 and entry.view is view and entry.bundle.artifact is state.source_artifact)
        result['guarded_returns'] = [dataclasses.asdict(edge) for edge in scope.guarded_returns]
    if isinstance(scope.chain, DeclaredFunctionEntryLink8616):
        result['declaration'] = scope.chain.admission.to_dict()
    return result
