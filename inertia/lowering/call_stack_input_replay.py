# cython: language_level=3, infer_types=True
"""Reconsume typed call arguments without invalidating architectural contexts.

Layer: Types/Lowering.
Responsibility: expose authenticated original arguments to a source-backed
Lowering consumer, then bind its actual arguments before any validation.
Unknown or corrupted contexts refuse before invoking that consumer.
Consumes alias, widening, and typed facts
Do not recover semantics from COD, source, assembly, or rendered C text
"""
from __future__ import annotations

import builtins
import operator
import typing
from collections.abc import Callable
from copy import copy
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen import c

from inertia.alias.scoped_call_stack_context import ScopedCallStackContext8616
from inertia.ir.real16_invocation_domain import Real16InvocationDomain8616
from inertia.pipeline.call_stack_input_outcome import CallStackInputStatus8616
from inertia.pipeline.errors import PipelineHardError

from .c_ast_utils import _iter_c_nodes_deep_8616, _replace_c_children_8616
from .call_stack_input_contracts import (
    CALL_STACK_INPUT_BINDING_TAG_8616,
    CallStackContextLayout8616,
    call_stack_context_layout_8616,
)
from .call_stack_inputs import apply_call_stack_input_lowering_8616
from .entry_stack_pointer_capture import StackPointerCaptureFunction8616


class _ReplayCodegen8616(Protocol):
    """Native codegen boundary needed by a call-input replay transaction."""

    cfunc: StackPointerCaptureFunction8616 | None


@cython.ccall
def _require_context_status_8616(
    codegen: object, status: CallStackInputStatus8616, message: object,
    *,
    scoped_context: ScopedCallStackContext8616 | None = None,
    scoped_caller_scope: Real16InvocationDomain8616 | None = None,
) -> None:
    """Authenticate the actual tree and retain every refusal counter in the error."""
    observed: object
    observed = apply_call_stack_input_lowering_8616(
        codegen, scoped_context=scoped_context, scoped_caller_scope=scoped_caller_scope)
    if observed is None or observed.status is not status:
        raise PipelineHardError(layer="types:call_stack_inputs", message=message,
            details=observed.to_dict() if observed is not None else {})


@cython.ccall
def _context_layouts_8616(wrappers: object) -> object:
    """Retain every authenticated layout, refusing any intervening inconsistency."""
    layout: object
    wrapper: object
    layouts: list[CallStackContextLayout8616] = []
    for wrapper in wrappers:
        layout = call_stack_context_layout_8616(wrapper)
        if layout is None:
            raise PipelineHardError(layer="types:call_stack_inputs", message="Authenticated call context lost its layout")
        layouts.append(layout)
    return layouts


def _project_original_calls_8616(root: object, replacements: object) -> object:
    """Copy ancestors of reopened contexts while retaining actual call identities."""
    copies: dict[cython.longlong, object] = {}

    def project(node: object) -> object:
        """Share unaffected nodes and preserve native DAG identity relationships."""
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


@cython.ccall
def _bind_ledger_callee_stubs_8616(codegen: object) -> cython.bint:
    """Bind CLI-recorded callee stubs onto structured calls lacking identity.

    The structured codegen resolves ``callee_func`` only for constant call
    targets; a declared-lane target expression may not be constant, leaving
    the field empty even though the CLI registered a callee stub for the
    exact callsite (the ``_call_sites`` ledger on the current decompile
    function: callsite→(target, return)). For each structured call with no
    ``callee_func`` whose ``ins_addr`` tag names a ledger entry, attach the
    ledger target's Function from the project KB with the project bound on
    the private slot the universal resolver checks. No address is guessed —
    the ledger target is the CLI-recorded direct-call proof.
    """
    bound: cython.bint = False
    project = getattr(codegen, "project", None)
    function = cast(object, getattr(project, "_inertia_current_decompile_function_8616", None))
    call_sites = getattr(function, "_call_sites", None)
    if function is None or not isinstance(call_sites, dict):
        return False
    kb_functions = getattr(getattr(getattr(function, "_function_manager", None), "_kb", None), "functions", None)
    if kb_functions is None:
        return False
    cfunc = getattr(codegen, "cfunc", None)
    statements = getattr(cfunc, "statements", None) if cfunc is not None else None
    if statements is None:
        return False
    for node in builtins.iter(_iter_c_nodes_deep_8616(statements)):
        if type(node).__name__ != "CFunctionCall" or getattr(node, "callee_func", None) is not None:
            continue
        tags = getattr(node, "tags", None)
        ins_addr = tags.get("ins_addr") if isinstance(tags, dict) else None
        if not isinstance(ins_addr, int):
            continue
        entry = call_sites.get(ins_addr)
        if not isinstance(entry, tuple) or len(entry) < 1 or not isinstance(entry[0], int):
            continue
        callee = kb_functions.function(addr=entry[0], create=False)
        if callee is None or not isinstance(getattr(callee, "addr", None), int):
            continue
        # Dynamic angr Function boundary: ``project`` is a read-only property
        # backed by ``_project``; the private slot carries the binding the
        # universal target resolver's identity check requires.
        try:
            callee._project = project
        except AttributeError:
            continue
        node.callee_func = callee
        bound = True
    return bound


def run_call_stack_input_aware_lowering_8616(
    codegen: object, consume: Callable[[], cython.bint],
    *,
    scoped_context: ScopedCallStackContext8616 | None = None,
    scoped_caller_scope: Real16InvocationDomain8616 | None = None,
) -> cython.bint:
    """Replay a source-backed consumer through fully authenticated call contexts.

    The consumer sees the original argument expressions, not their capture
    temporaries. A changed tree receives fresh ordered contexts. An unchanged
    consumption retains its original tree, local IDs and call identities.
    Consumer exceptions propagate; this owner restores only its own projection.
    Scoped evidence replays only under the offered context and caller
    domain — without them the status check refuses before the consumer runs.
    """
    function: object
    arguments: object
    call: object
    layout: object
    function = cast(_ReplayCodegen8616, codegen).cfunc
    if function is None:
        return consume()
    _bind_ledger_callee_stubs_8616(codegen)
    original_root = function.statements
    wrappers = [node for node in builtins.iter(_iter_c_nodes_deep_8616(original_root))
                if isinstance(node, c.CMultiStatementExpression) and CALL_STACK_INPUT_BINDING_TAG_8616 in node.tags]
    if not wrappers:
        return consume()
    # A regenerated tree carries new node identities: the GP owner's pinned
    # ownership record must cover this generation before the call-input gate
    # re-checks esp-lane ownership, so the idempotent owner re-runs and
    # rebinds its record to the current tree.
    from .gp_register_state import lower_architectural_gp_register_state_8616

    lower_architectural_gp_register_state_8616(codegen)
    # A fresh codegen loses the capture marker attr; the wrappers carry the
    # retained authorities, so the marker is reconstructed from them and the
    # republish re-proves every use against the current source.
    from .entry_stack_pointer_capture import EntryStackPointerCapture8616

    if getattr(codegen, "_inertia_last_entry_capture_marker_8616", None) is None:
        marker_uses = tuple(
            wrapper.tags[CALL_STACK_INPUT_BINDING_TAG_8616].authority
            for wrapper in builtins.iter(wrappers)
            if isinstance(getattr(wrapper, "tags", None), dict)
            and isinstance(wrapper.tags.get(CALL_STACK_INPUT_BINDING_TAG_8616), object)
            and getattr(wrapper.tags.get(CALL_STACK_INPUT_BINDING_TAG_8616), "authority", None) is not None
        )
        if marker_uses:
            cast(typing.Any, codegen)._inertia_last_entry_capture_marker_8616 = EntryStackPointerCapture8616(
                function.addr, marker_uses)
    # A context that saved a result its callsite evidence proves unobserved
    # cannot be typed once that evidence exists: dispose of that result before
    # the status check reads the contexts.
    from .unobserved_call_results import lower_unobserved_call_result_assignments_8616

    lower_unobserved_call_result_assignments_8616(codegen)
    _observed_contexts = apply_call_stack_input_lowering_8616(
        codegen, scoped_context=scoped_context, scoped_caller_scope=scoped_caller_scope)
    if _observed_contexts is None or _observed_contexts.status not in (
            CallStackInputStatus8616.STABLE, CallStackInputStatus8616.MATERIALIZED):
        # Stable retained contexts or a fresh authenticated rematerialization
        # over the current capture both prove the call contexts; anything
        # else cannot reopen them.
        raise PipelineHardError(
            layer="types:call_stack_inputs",
            message="Cannot reopen unproved call contexts",
            details=_observed_contexts.to_dict() if _observed_contexts is not None else {},
        )
    if _observed_contexts is not None and _observed_contexts.status is CallStackInputStatus8616.MATERIALIZED:
        # The status check may have rematerialized the contexts (authentic
        # drift unwrap): the wrapper nodes collected before it are detached
        # now, so re-collect them from the live tree before laying out.
        wrappers = [node for node in builtins.iter(_iter_c_nodes_deep_8616(function.statements))
                    if isinstance(node, c.CMultiStatementExpression) and CALL_STACK_INPUT_BINDING_TAG_8616 in node.tags]
        if not wrappers:
            return consume()
    layouts = _context_layouts_8616(wrappers)
    saved_arguments = [(layout.call, layout.call.args) for layout in iter(layouts)]
    replacements = {id(wrapper): layout.call for wrapper, layout in builtins.iter(zip(wrappers, layouts, strict=True))}
    retained = False
    try:
        for layout in layouts:
            layout.call.args = list(layout.original_arguments)
        function.statements = _project_original_calls_8616(original_root, replacements)
        changed = consume()
        if not changed and any(operator.ne(tuple(layout.call.args or []), layout.original_arguments) for layout in iter(layouts)):
            raise PipelineHardError(layer="types:call_stack_inputs", message="Consumer changed arguments without recording a mutation")
        if changed:
            _require_context_status_8616(
                codegen, CallStackInputStatus8616.MATERIALIZED,
                "Replayed arguments lack call contexts",
                scoped_context=scoped_context, scoped_caller_scope=scoped_caller_scope)
            retained = True
    finally:
        if not retained:
            for call, arguments in saved_arguments:
                call.args = arguments
            function.statements = original_root
    if not changed:
        _require_context_status_8616(
            codegen, CallStackInputStatus8616.STABLE,
            "Unchanged replay invalidated call contexts",
            scoped_context=scoped_context, scoped_caller_scope=scoped_caller_scope)
    return changed
