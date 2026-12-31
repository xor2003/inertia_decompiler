# cython: language_level=3, infer_types=True
"""Check actual architectural SP call inputs against fresh source positions.

Layer: Validation.
Responsibility: independently prove ordered call contexts and their word writes,
then expose only those proved protocol nodes as logical calls to existing tail
observation. Malformed or missing contexts remain explicit semantic failures.
No emitted tree is changed, and no tag alone authorizes normalization.
Owns canonical equivalence checking and validation diagnostics
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof
"""
from __future__ import annotations

import builtins
import dataclasses
import operator
import os
import time
from collections.abc import Sequence
from copy import copy
from dataclasses import field
from enum import StrEnum
from typing import Protocol, cast

import cython
import z3
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import SimTypeInt
from angr.sim_variable import SimTemporaryVariable

from inertia.alias.call_stack_positions import (
    CallStackPosition8616,
    prove_call_stack_position_8616,
)
from inertia.alias.scoped_call_stack_context import ScopedCallStackContext8616
from inertia.ir.core import IRFunctionArtifact
from inertia.ir.real16_invocation_domain import Real16InvocationDomain8616
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616, _replace_c_children_8616
from inertia.lowering.call_stack_input_contracts import (
    CALL_STACK_INPUT_BINDING_TAG_8616,
    CallStackInputBinding8616,
    call_stack_context_layout_8616,
    call_stack_temporary_8616,
    call_stack_value_size_8616,
    current_call_stack_source_8616,
    direct_call_target_8616,
)
from inertia.lowering.call_stack_value_uses import CallStackValueUse8616, call_stack_value_uses_8616
from inertia.lowering.entry_stack_pointer_capture import (
    EntryStackPointerCaptureObservation8616,
    ScopedCallPositionAuthority8616,
    StackPointerCaptureFunction8616,
    observe_entry_stack_pointer_capture_8616,
)
from inertia.lowering.gp_register_state import runtime_gp_expression_view_8616
from inertia.lowering.runtime_sp_ownership import (
    runtime_sp_ownership_scope_8616,
    unowned_runtime_sp_observations_8616,
)
from inertia.lowering.scoped_call_overlay import retained_scoped_call_overlay_8616
from inertia.semantics.callsite_summary import structured_callsite_addr_8616


class _ActualCodegenRoot8616(Protocol):
    """Current declaration and source publication at the native boundary."""

    cfunc: StackPointerCaptureFunction8616 | None
    _inertia_vex_ir_artifact: IRFunctionArtifact | None


class CallContextRefusal8616(StrEnum):
    """First unsatisfied contract while checking one marked call."""

    LAYOUT = "layout"
    CAPTURE_UNAVAILABLE = "capture_unavailable"
    POSITION = "position"
    TEMPORARIES = "temporaries"
    AUTHORITY = "authority"
    ENTRY_TEMPORARY = "entry_temporary"
    CALL_IDENTITY = "call_identity"
    PRE_WRITE = "pre_write"
    POST_WRITE = "post_write"


class CallStackInputIssueKind8616(StrEnum):
    """Failures of the actual source-required architectural call input."""

    SOURCE = "call_stack_input_source"
    MISSING = "call_stack_input_missing"
    INVALID = "call_stack_input_invalid"


@dataclasses.dataclass(frozen=True, )
class CallStackInputIssue8616:
    """One typed input failure retaining its exact source scope."""

    kind: CallStackInputIssueKind8616
    callsite_addr: int | None
    reason: CallContextRefusal8616 | None = None
    marker_site: int | None = None

    def token(self) -> str:
        """Adapt structured evidence to the existing tail issue-token boundary."""
        suffix = "unknown" if self.callsite_addr is None else f"0x{self.callsite_addr:x}"
        return f"{self.kind.value}@{suffix}"


@dataclasses.dataclass(frozen=True, )
class _CallStackInputObservation8616:
    """Neutral observation shared by the universal and scoped verdict types."""

    root: object
    raw_fact_count: cython.longlong
    materialized_count: cython.longlong
    issues: tuple[CallStackInputIssue8616, ...]

    def issue_tokens(self) -> tuple[str, ...]:
        """Export all failures without filtering a stable observable delta."""
        return tuple(issue.token() for issue in iter(self.issues))


@dataclasses.dataclass(frozen=True, )
class _CallStackInputWalk8616(_CallStackInputObservation8616):
    """One validation walk, naming which verified contexts needed a scoped proof."""

    bound_callsites: tuple[cython.longlong, ...] = ()
    transfer_callsites: tuple[cython.longlong, ...] = ()


@dataclasses.dataclass(frozen=True, )
class CallStackInputValidationScope8616:
    """The retained scoped overlay a scope-restricted verdict revalidated under.

    ``bound_callsites`` name the CALLs proven through a scoped carrier and
    ``transfer_callsites`` those proven on the scoped solve with their own
    universal transfer. A verdict carrying this scope is never a universal
    pass, whatever its issues say: the caller is accepted only under its
    declared entry.
    """

    caller_scope: Real16InvocationDomain8616 = field(compare=False, repr=False)
    context: ScopedCallStackContext8616 = field(compare=False, repr=False)
    bound_callsites: tuple[cython.longlong, ...]
    transfer_callsites: tuple[cython.longlong, ...]


@dataclasses.dataclass(frozen=True, )
class CallStackInputValidation8616(_CallStackInputObservation8616):
    """Pure logical view and the census that authorizes each projected context.

    ``scope`` is ``None`` for a universal verdict. Set, it names the retained
    overlay every verified context revalidated under: the verdict is then
    scope-restricted by construction and stays conditional through the
    caller's declared entry premise.
    """

    scope: CallStackInputValidationScope8616 | None = field(
        default=None, compare=False, repr=False,
    )

    @property
    def scope_restricted(self) -> cython.bint:
        """Return whether the verified contexts needed the retained scoped overlay."""
        return self.scope is not None


@dataclasses.dataclass(frozen=True, )
class _SpEquation8616:
    """Independent symbolic entry and current values for one word-state equation."""

    entry_id: cython.longlong
    entry: z3.BitVecRef
    current: z3.BitVecRef


@cython.ccall
def _sp_leaf(expression: object, equation: _SpEquation8616) -> z3.BitVecRef | None:
    """Interpret constants and canonical storage, never local names as proof."""
    view: object
    if call_stack_temporary_8616(expression, equation.entry_id):
        return equation.entry & 0xffff
    if isinstance(expression, c.CConstant) and type(expression.value) is int:
        return z3.BitVecVal(expression.value & 0xffffffff, 32)
    if isinstance(expression, c.CVariable):
        view = runtime_gp_expression_view_8616(expression)
        if view is not None and view.register_name == "esp":
            return equation.current
    return None


def _sp_value(expression: object, equation: _SpEquation8616, depth: cython.longlong = 0) -> z3.BitVecRef | None:
    """Interpret supported unsigned operations and exact signed/unsigned casts."""
    leaf: object
    left: object
    operation: object
    right: object
    value: object
    if depth > 16:
        return None
    leaf = _sp_leaf(expression, equation)
    if leaf is not None:
        return leaf
    if isinstance(expression, c.CTypeCast):
        value = _sp_value(expression.expr, equation, depth + 1)
        size = call_stack_value_size_8616(expression.dst_type)
        if value is None or not isinstance(expression.dst_type, SimTypeInt) or size not in {2, 4}:
            return None
        if size == 4:
            return value
        word = z3.Extract(15, 0, value)
        return z3.SignExt(16, word) if expression.dst_type.signed else z3.ZeroExt(16, word)
    if not isinstance(expression, c.CBinaryOp):
        return None
    if not isinstance(expression.type, SimTypeInt) or expression.type.signed or call_stack_value_size_8616(expression.type) != 4:
        return None
    left = _sp_value(expression.lhs, equation, depth + 1)
    right = _sp_value(expression.rhs, equation, depth + 1)
    if left is None or right is None:
        return None
    operations = {"Add": lambda: left + right, "Sub": lambda: left - right,
                  "And": lambda: left & right, "Or": lambda: left | right}
    operation = operations.get(expression.op)
    return None if operation is None else operation()


@cython.ccall
def _authority_refusal_8616(
    marker: CallStackInputBinding8616,
    source: IRFunctionArtifact,
    capture: EntryStackPointerCaptureObservation8616,
    scoped_context: ScopedCallStackContext8616 | None,
    scoped_caller_scope: Real16InvocationDomain8616 | None,
) -> CallContextRefusal8616 | None:
    """Distinguish an expired observed capture from a mismatched authority."""
    position: object
    authority = marker.authority
    if type(authority) is ScopedCallPositionAuthority8616:
        # The capture observer has already re-proved every use against this
        # source and scope in this walk. Equality alone cannot share evidence.
        if (scoped_context is not None and scoped_context is authority.result.context
                and scoped_caller_scope is authority.result.caller_scope and source is authority.result.artifact):
            for checked in capture.uses:
                if checked is authority:
                    # The capture was live on observation. Expiry during this
                    # walk must reach the same absolute refusal as a missing capture.
                    if scoped_context.expired_8616:
                        return CallContextRefusal8616.CAPTURE_UNAVAILABLE
                    return None
        if authority.is_current_for(
            source, scoped_context=scoped_context,
            scoped_caller_scope=scoped_caller_scope,
        ) and authority in capture.uses:
            return None
        return CallContextRefusal8616.AUTHORITY
    position = marker.position
    if type(authority) is not CallStackPosition8616 or position is None:
        return CallContextRefusal8616.AUTHORITY
    fresh = prove_call_stack_position_8616(source, position.block_addr, position.instruction_index).proof
    if operator.eq(fresh, position) and authority in capture.uses:
        return None
    return CallContextRefusal8616.AUTHORITY


@cython.ccall
def _verify_context(codegen: object, wrapper: c.CMultiStatementExpression, source: IRFunctionArtifact,
                    capture: EntryStackPointerCaptureObservation8616 | None,
                    value_use: CallStackValueUse8616,
                    scoped_context: ScopedCallStackContext8616 | None = None,
                    scoped_caller_scope: Real16InvocationDomain8616 | None = None,
                    ) -> _VerifiedContext8616 | CallContextRefusal8616:
    """Close source, immutable input, ordered layout and independent SP equations."""
    layout: object
    position: object
    layout = call_stack_context_layout_8616(wrapper, value_use=value_use)
    if layout is None:
        return CallContextRefusal8616.LAYOUT
    if capture is None:
        return CallContextRefusal8616.CAPTURE_UNAVAILABLE
    marker, position = layout.marker, layout.marker.position
    if position is None:
        return CallContextRefusal8616.POSITION
    if not _declared_temporaries_8616(codegen, wrapper, marker):
        return CallContextRefusal8616.TEMPORARIES
    refusal = _authority_refusal_8616(marker, source, capture, scoped_context, scoped_caller_scope)
    if refusal is not None:
        return refusal
    if not call_stack_temporary_8616(capture.value, marker.entry_tmp_id):
        return CallContextRefusal8616.ENTRY_TEMPORARY
    if operator.ne(structured_callsite_addr_8616(layout.call), position.callsite_addr) or operator.ne(direct_call_target_8616(codegen, layout.call), position.target_addr):
        return CallContextRefusal8616.CALL_IDENTITY
    if not _sp_write(layout.pre_write, marker.entry_tmp_id, position.callee_entry_offset):
        return CallContextRefusal8616.PRE_WRITE
    if not _sp_write(layout.post_write, marker.entry_tmp_id, position.caller_after_offset):
        return CallContextRefusal8616.POST_WRITE
    logical = copy(layout.call)
    logical.args = list(layout.original_arguments)
    return _VerifiedContext8616(wrapper, marker, logical)


def _rejected_context_8616(
    wrapper: c.CMultiStatementExpression,
    source: IRFunctionArtifact,
    reason: CallContextRefusal8616,
) -> CallStackInputIssue8616:
    """Retain a diagnostic site separately from the unproven source address."""
    marker = wrapper.tags.get(CALL_STACK_INPUT_BINDING_TAG_8616)
    position = marker.position if type(marker) is CallStackInputBinding8616 else None
    site = position.callsite_addr if type(position) is CallStackPosition8616 else None
    path = os.environ.get("INERTIA_DEBUG_PASS_TIMES")
    if path:
        authority = marker.authority if type(marker) is CallStackInputBinding8616 else None
        details = ""
        if type(authority) is ScopedCallPositionAuthority8616:
            result = authority.result
            deadline = result.context.deadline
            remaining = None if deadline is None else deadline - time.monotonic()
            details = (f" source_match={result.artifact is source} expired={result.context.expired_8616}"
                       f" remaining={remaining}")
        label = "unknown" if site is None else f"0x{site:x}"
        with open(path, "a") as trace:
            trace.write(f"[pass] CSI invalid site={label} reason={reason.value}{details} wall={time.perf_counter():.2f}\n")
    return CallStackInputIssue8616(CallStackInputIssueKind8616.INVALID, None, reason, site)


def _unowned_sp_use(codegen: object, function_addr: cython.longlong, root: object, capture: EntryStackPointerCaptureObservation8616 | None,
                    contexts: list[_VerifiedContext8616]) -> cython.bint:
    """Refuse retained/current SP observations with no proved owner.

    The capture assignment and every verified context own the observations
    under them. Beyond that the contracts owner's runtime-SP scope applies —
    the same rule the materializing gate enforces: a present capture backs the
    canonical esp lane, and the GP-lowering owner's pinned materializations
    are owned. A stricter rule here would refuse every tree the gate built.
    """
    allowed: tuple[object, ...] = ((capture.assignment,) if capture is not None else ()) + tuple(
        context.wrapper for context in builtins.iter(contexts)
    )
    scope = runtime_sp_ownership_scope_8616(codegen, function_addr, capture)
    return bool(unowned_runtime_sp_observations_8616(root, allowed, scope))

@cython.ccall
def _sp_write(statement: object, entry_id: cython.longlong, offset: cython.longlong) -> cython.bint:
    """Prove the exact source entry value and preservation of arbitrary upper ESP."""
    actual: object
    view: object
    if not isinstance(statement, c.CAssignment) or not isinstance(statement.lhs, c.CVariable):
        return False
    view = runtime_gp_expression_view_8616(statement.lhs)
    if view is None or view.register_name != "esp":
        return False
    entry, current = z3.BitVecs("call_entry_esp call_current_esp", 32)
    actual = _sp_value(statement.rhs, _SpEquation8616(entry_id, entry, current))
    if actual is None:
        return False
    expected = (current & 0xffff0000) | ((entry + offset) & 0xffff)
    solver = z3.Solver()
    solver.set(timeout=1000)
    solver.add(operator.ne(actual, expected))
    return bool(operator.eq(solver.check(), z3.unsat))


@cython.ccall
def _declared_temporaries_8616(codegen: object, wrapper: c.CMultiStatementExpression,
                              marker: CallStackInputBinding8616) -> cython.bint:
    """Require protocol uses to match the actual owned C local declarations."""
    function: object
    node: object
    value: object
    function = cast(_ActualCodegenRoot8616, codegen).cfunc
    if function is None:
        return False
    identities = {marker.entry_tmp_id, *marker.argument_tmp_ids}
    if marker.result_tmp_id is not None:
        identities.add(marker.result_tmp_id)
    declarations = {variable.tmp_id: value for variable, value in builtins.iter(function.variables_in_use.items())
                    if isinstance(variable, SimTemporaryVariable) and variable.tmp_id in identities}
    if operator.ne(len(declarations), len(identities)):
        return False
    for value in declarations.values():
        if operator.ne(function.variable_manager.get_variable_type(value.variable), value.type):
            return False
    for node in _iter_c_nodes_deep_8616(wrapper):
        if isinstance(node, c.CVariable) and isinstance(node.variable, SimTemporaryVariable) and node.variable.tmp_id in identities:
            declared = declarations[node.variable.tmp_id]
            if (node.variable.name, node.variable.size, node.variable.ident, node.type) != (
                    declared.variable.name, declared.variable.size, declared.variable.ident, declared.type):
                return False
    return True


@dataclasses.dataclass(frozen=True, )
class _VerifiedContext8616:
    """Ephemeral original-call projection after all protocol obligations close."""

    wrapper: c.CMultiStatementExpression
    marker: CallStackInputBinding8616
    logical_call: c.CFunctionCall


@dataclasses.dataclass(frozen=True, )
class _SyntacticCallProjection8616:
    """Original-call projection of one owned context whose verification refused.

    Naming only: the wrapper's layout parses, so the summary families see the
    same call the verified view shows, whichever side of a compared boundary
    could verify its contexts. It grants no authority; the wrapper's
    verification issues are reported unchanged.
    """

    wrapper: c.CMultiStatementExpression
    logical_call: c.CFunctionCall


def _syntactic_call_projection_8616(
    wrapper: c.CMultiStatementExpression,
) -> _SyntacticCallProjection8616 | None:
    """Project one unverified owned wrapper to its original call when its layout parses.

    ``call_stack_context_layout_8616`` without a value use is syntax
    inspection only; the returned projection is never a verified context.
    """
    layout = call_stack_context_layout_8616(wrapper)
    if layout is None:
        return None
    logical = copy(layout.call)
    logical.args = list(layout.original_arguments)
    return _SyntacticCallProjection8616(wrapper, logical)


def _logical_view(
    root: object, contexts: Sequence[_VerifiedContext8616 | _SyntacticCallProjection8616],
) -> object:
    """Copy only the declared C graph, retaining immutable external metadata."""
    replacements = {id(item.wrapper): item.logical_call for item in iter(contexts)}
    copies: dict[cython.longlong, object] = {}

    def project(node: object) -> object:
        """Retain unchanged identities and copy only ancestors of replaced contexts."""
        if id(node) in replacements:
            return replacements[id(node)]
        if id(node) in copies:
            return copies[id(node)]
        candidate = copy(node)
        copies[id(node)] = candidate
        changed = _replace_c_children_8616(candidate, project,
            should_process_child=lambda current, _field: current is candidate)
        result = candidate if changed else node
        copies[id(node)] = result
        return result

    return project(root)



def _validate_call_inputs_8616(
    codegen: object, root: object,
    scoped_context: ScopedCallStackContext8616 | None,
    scoped_caller_scope: Real16InvocationDomain8616 | None,
) -> _CallStackInputWalk8616:
    """Run the walk; a scoped walk is one declared-entry dependency request.

    Every context of a scoped walk re-proves its position, and each proof
    re-validates the same caller and callee domains. Inside one request those
    verdicts are recalled after the first proof instead of being re-derived ten
    times; the universal walk opens no request and is unchanged.
    """
    if scoped_context is None:
        return _validate_call_inputs_under_request_8616(codegen, root, None, None)
    # Deferred: the traversal owner imports this package's IR consumers lazily.
    from inertia.ir.native_import_surface_cache import native_import_request_8616
    from inertia.ir.segment_call_preservation import (
        declared_entry_dependency_traversal_scope_8616,
    )

    with native_import_request_8616(), declared_entry_dependency_traversal_scope_8616():
        return _validate_call_inputs_under_request_8616(
            codegen, root, scoped_context, scoped_caller_scope)


def _unknown_source_8616(codegen: object, root: object) -> _CallStackInputWalk8616:
    """Keep failed source authentication visible instead of treating it as no calls."""
    try:
        source = cast(_ActualCodegenRoot8616, codegen)._inertia_vex_ir_artifact
    except AttributeError:
        source = None
    raw = (sum(instruction.op == "CALL" for block in iter(source.blocks) for instruction in iter(block.instrs))
           if isinstance(source, IRFunctionArtifact) else 0)
    issues = (CallStackInputIssue8616(CallStackInputIssueKind8616.SOURCE, None),) if raw else ()
    return _CallStackInputWalk8616(root, raw, 0, issues)


def _validate_call_inputs_under_request_8616(
    codegen: object, root: object,
    scoped_context: ScopedCallStackContext8616 | None,
    scoped_caller_scope: Real16InvocationDomain8616 | None,
) -> _CallStackInputWalk8616:
    """Shared validation walk parameterized by the offered context and domain."""
    function: object
    source: object
    verified: object
    call: object
    wrapper: object
    source = current_call_stack_source_8616(codegen)
    if source is None:
        return _unknown_source_8616(codegen, root)
    calls = [instruction for block in iter(source.blocks) for instruction in iter(block.instrs) if instruction.op == "CALL"]
    # Consumed stack-probe calls have no C node.
    # The dynamic angr codegen boundary publishes their sites only when present.
    consumed_probe = getattr(codegen, "_inertia_probe_consumed_callsites_8616", None)
    if isinstance(consumed_probe, frozenset) and consumed_probe:
        calls = [instruction for instruction in iter(calls) if instruction.addr not in consumed_probe]
    function = cast(_ActualCodegenRoot8616, codegen).cfunc
    if calls and (function is None or function.statements is not root):
        return _CallStackInputWalk8616(root, len(calls), 0,
            (CallStackInputIssue8616(CallStackInputIssueKind8616.SOURCE, None),))
    wrappers = [node for node in builtins.iter(_iter_c_nodes_deep_8616(root))
                if isinstance(node, c.CMultiStatementExpression) and CALL_STACK_INPUT_BINDING_TAG_8616 in node.tags]
    capture = (observe_entry_stack_pointer_capture_8616(
        codegen, source, scoped_context=scoped_context,
        scoped_caller_scope=scoped_caller_scope)
        if wrappers else None)
    contexts: list[_VerifiedContext8616] = []
    projections: list[_VerifiedContext8616 | _SyntacticCallProjection8616] = []
    issues: list[CallStackInputIssue8616] = []
    value_uses = call_stack_value_uses_8616(root)
    projection: _VerifiedContext8616 | _SyntacticCallProjection8616 | None
    for wrapper in wrappers:
        verified = _verify_context(codegen, wrapper, source, capture,
                                   value_uses.get(id(wrapper), CallStackValueUse8616.UNKNOWN),
                                   scoped_context=scoped_context,
                                   scoped_caller_scope=scoped_caller_scope)
        if isinstance(verified, CallContextRefusal8616):
            issues.append(_rejected_context_8616(wrapper, source, verified))
            projection = _syntactic_call_projection_8616(wrapper)
        else:
            contexts.append(verified)
            projection = verified
        if projection is not None:
            projections.append(projection)
    for call in calls:
        count = sum(
            item.marker.position is not None
            and operator.eq(item.marker.position.callsite_addr, call.addr)
            for item in iter(contexts))
        if count != 1:
            issues.append(CallStackInputIssue8616(CallStackInputIssueKind8616.MISSING, call.addr))
    if contexts and (
        function is None or _unowned_sp_use(codegen, function.addr, root, capture, contexts)
    ):
        issues.append(CallStackInputIssue8616(CallStackInputIssueKind8616.INVALID, None))
    # The observed tree names every parseable owned context by its original
    # call, verified or not, so no summary family depends on which side of a
    # compared boundary could verify; the issues above stay the verdict.
    logical = _logical_view(root, projections) if projections else root
    scoped_sites = tuple(
        (item.marker.position.callsite_addr, item.marker.authority)
        for item in iter(contexts)
        if item.marker.position is not None
        and type(item.marker.authority) is ScopedCallPositionAuthority8616
    )
    return _CallStackInputWalk8616(
        logical, len(calls), len(contexts), tuple(issues),
        tuple(sorted(site for site, authority in iter(scoped_sites)
                     if authority.result.carrier is not None)),
        tuple(sorted(site for site, authority in iter(scoped_sites)
                     if authority.result.carrier is None)),
    )


def call_stack_validation_retry_allowed_8616(codegen: object) -> bool:
    """Reject retries that require renewal of the current source's scoped proof.

    Permission to retry never certifies a call. Each candidate still needs
    independent validation, including after replacement of the source IR.
    """
    from inertia.lowering.scoped_call_overlay import scoped_call_source_expired_8616

    return not scoped_call_source_expired_8616(codegen)


@cython.ccall
def validate_call_stack_inputs_8616(codegen: object, root: object) -> CallStackInputValidation8616:
    """Require one independently verified architectural input per real source CALL.

    A codegen that retained a scoped overlay for its current source — a
    declared-lane caller the universal proof refused — is validated under
    that overlay, and the verdict names the scope it needed. Such a verdict
    is scope-restricted, never a universal pass.
    """
    overlay: object
    scope: object
    source = current_call_stack_source_8616(codegen)
    overlay = None if source is None else retained_scoped_call_overlay_8616(codegen, source)
    if overlay is None:
        observed = _validate_call_inputs_8616(codegen, root, None, None)
        return CallStackInputValidation8616(
            observed.root, observed.raw_fact_count,
            observed.materialized_count, observed.issues)
    observed = _validate_call_inputs_8616(
        codegen, root, overlay.context, overlay.caller_scope)
    scope = None
    if observed.materialized_count:
        scope = CallStackInputValidationScope8616(
            overlay.caller_scope, overlay.context,
            observed.bound_callsites, observed.transfer_callsites,
        )
    return CallStackInputValidation8616(
        observed.root, observed.raw_fact_count, observed.materialized_count,
        observed.issues, scope)


@dataclasses.dataclass(frozen=True, )
class ScopedCallStackInputValidation8616(_CallStackInputObservation8616):
    """Scope-restricted verdict; never substitutable for universal validation.

    ``complete`` names scoped-only success: every independently verified
    context revalidated under the offered caller domain and binding context,
    with no claim that the same calls would verify context-free. Universal
    consumers reading a plain ``CallStackInputValidation8616`` cannot accept
    this type.
    """

    caller_scope: Real16InvocationDomain8616
    context: ScopedCallStackContext8616

    @property
    def complete(self) -> cython.bint:
        """Scoped success: every source CALL verified under the offered scope."""
        return (not self.issues
                and operator.eq(self.materialized_count, self.raw_fact_count)
                and self.raw_fact_count > 0)


@cython.ccall
def validate_scoped_call_stack_inputs_8616(
    codegen: object,
    root: object,
    *,
    scoped_context: ScopedCallStackContext8616,
    scoped_caller_scope: Real16InvocationDomain8616,
) -> ScopedCallStackInputValidation8616:
    """Independently verify scoped call inputs under the offered authority.

    The context is required: a scoped tree cannot be accepted without the
    binding set its markers claim. The verdict is a distinct type whose
    ``complete`` is explicitly scope-restricted — never a universal pass.
    """
    observed = _validate_call_inputs_8616(
        codegen, root, scoped_context, scoped_caller_scope)
    return ScopedCallStackInputValidation8616(
        observed.root, observed.raw_fact_count, observed.materialized_count,
        observed.issues, scoped_caller_scope, scoped_context)
