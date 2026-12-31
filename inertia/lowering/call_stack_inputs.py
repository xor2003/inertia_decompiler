# cython: language_level=3, infer_types=True
"""Materialize source-proved architectural SP inputs at generated calls.

Layer: Types/Lowering.
Responsibility: preserve argument evaluation, invoke the original call once,
and publish its proved caller-after word through the canonical register owner.
Unknown positions, effects or remaining unowned ESP uses keep the input tree.
Consumes alias, widening, and typed facts
Do not recover semantics from COD, source, assembly, or rendered C text
"""
from __future__ import annotations

import builtins
import dataclasses
import logging
import operator
import os
import typing
from contextlib import ExitStack
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import SimType, SimTypeBottom, SimTypeNum
from angr.sim_variable import SimTemporaryVariable

from inertia.alias.call_stack_positions import CallStackPosition8616, prove_call_stack_position_8616
from inertia.alias.scoped_call_stack_context import ScopedCallStackContext8616
from inertia.alias.scoped_call_stack_positions import prove_scoped_call_stack_position_8616
from inertia.ir.call_stack_coordinates import IRCallStackCoordinates8616
from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr
from inertia.ir.real16_invocation_domain import Real16InvocationDomain8616
from inertia.pipeline.call_stack_input_outcome import (
    CallStackInputFailure8616,
    CallStackInputResult8616,
    CallStackInputStats8616,
    CallStackInputStatus8616,
)
from inertia.pipeline.errors import PipelineHardError
from inertia.semantics.callee_stack_effects import CalleeStackCallResult8616
from inertia.semantics.callsite_summary import callsite_summary_inventory_8616, structured_callsite_addr_8616
from inertia.semantics.compiler_helpers import is_x86_16_registered_stack_probe_target_8616

from .c_ast_utils import _iter_c_nodes_deep_8616, _replace_c_children_8616, _same_c_expression_8616
from .call_stack_input_contracts import (
    CALL_STACK_INPUT_BINDING_TAG_8616,
    CallStackInputAuthority8616,
    CallStackInputBinding8616,
    call_stack_argument_is_stable_8616,
    call_stack_argument_value_type_8616,
    call_stack_authority_position_8616,
    call_stack_context_layout_8616,
    call_stack_has_runtime_sp_8616,
    call_stack_republication_layout_8616,
    call_stack_value_size_8616,
    current_call_stack_source_8616,
    direct_call_target_8616,
    saved_call_context_result_8616,
)
from .call_stack_value_uses import CallStackValueUse8616, call_stack_value_uses_8616
from .call_stack_byte_arguments import project_call_stack_byte_arguments_8616
from .call_stack_word_arguments import project_call_stack_word_arguments_8616
from .entry_stack_pointer_capture import (
    EntryStackPointerCapture8616,
    EntryStackPointerCaptureObservation8616,
    ScopedCallPositionAuthority8616,
    StackPointerCaptureFunction8616,
    entry_stack_pointer_projection_8616,
    prepare_entry_stack_pointer_capture_8616,
    revalidate_entry_stack_pointer_capture_8616,
)
from .gp_register_state import runtime_gp_state_assignment_8616
from .runtime_sp_ownership import (
    RuntimeSPOwnershipScope8616,
    runtime_sp_ownership_scope_8616,
    unowned_runtime_sp_observations_8616,
)
from .scoped_call_overlay import (
    ScopedCallRescueAttempt8616,
    ScopedCallRescueStatus8616,
    effective_scoped_call_inputs_8616,
    rescue_budget_seconds_8616,
    rescue_scoped_call_overlay_8616,
    retain_scoped_call_overlay_8616,
    retain_scoped_call_rescue_attempt_8616,
)
from .semantic_cast import CSemanticCast8616


class _CodegenBindings8616(Protocol):
    """Native declaration and owned result publication boundary."""

    cfunc: StackPointerCaptureFunction8616 | None
    _inertia_call_stack_input_lowering_8616: CallStackInputResult8616 | None


@dataclasses.dataclass(frozen=True, )
class _CallPlan8616:
    """One complete preflight plan before any argument or tree changes."""

    call: c.CFunctionCall
    authority: CallStackInputAuthority8616
    arguments: tuple[object, ...]
    value_use: CallStackValueUse8616

    @property
    def position(self) -> CallStackPosition8616:
        """Project scalar coordinates for SP writes; never proof by itself."""
        position: object
        position = call_stack_authority_position_8616(self.authority)
        assert position is not None
        return position


@cython.ccall

def _csi_log_8616(label: object, sites: cython.longlong, plans: cython.longlong) -> None:
    """Log one lowering decision when pass-time diagnostics are enabled."""
    import os as _csi_os
    import time as _csi_time

    if _csi_os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(_csi_os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _csi_f:
            _csi_f.write("[pass] CSI %s sites=%d plans=%d wall=%.2f\n"
                         % (label, sites, plans, _csi_time.perf_counter()))


def _report_refused_callee_ir_8616(call: IRInstr) -> None:
    """Expose the first retained IR cause after call-position rescue failed."""
    effect = call.call_stack_effect
    if effect is None or effect.stack_coordinates is None:
        return
    coordinates = cast("IRCallStackCoordinates8616", effect.stack_coordinates)
    proof = cast("CalleeStackCallResult8616 | None", coordinates.callee_sp_proof)
    if proof is None or not proof.ir_refusals or proof.callsite_addr != call.addr:
        return
    reason = proof.ir_refusals[0]
    logging.getLogger(__name__).warning(
        "Call stack position unproved: call=%s target=%s block=%s cause=%s detail=%s refusals=%d",
        hex(call.addr) if call.addr is not None else "unknown",
        hex(proof.target_addr) if proof.target_addr is not None else "unknown",
        hex(reason.block_addr) if reason.block_addr is not None else "unknown",
        reason.kind, reason.detail, len(proof.ir_refusals),
    )


def _csi_refusal_detail_8616(
    source: IRFunctionArtifact, site_addr: cython.longlong,
    scoped_context: object, scoped_caller_scope: object,
    block: IRBlock, index: cython.longlong, authority: object,
    codegen: object = None,
) -> None:
    """Dump the exact position-refusal cause for one CALL site (diagnostics)."""
    import os as _csi_os

    if not _csi_os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        return
    if scoped_context is None:
        universal = prove_call_stack_position_8616(source, block.addr, index)
        refusal = universal.refusal
        cause = "universal refusal=%s" % (
            refusal.value if refusal is not None else "none")
        if refusal is not None and refusal.value == "unproven_effect":
            call_instr = block.instrs[index]
            effect = call_instr.call_stack_effect
            if effect is None:
                cause += " [no-effect]"
            else:
                coords = effect.stack_coordinates
                if coords is None:
                    cause += " [no-coords]"
                elif coords.source is None or coords.return_addr is None or coords.return_frame_bytes is None:
                    cause += " [coords-incomplete]"
                elif not coords.has_proven_sp_delta:
                    cause += " [sp-delta-unproven refusals=%s]" % (
                        ",".join(item.value for item in iter(coords.refusals))
                        or "none",)

                elif coords.net_sp_delta is None or effect.net_stack_delta != coords.net_sp_delta:
                    cause += " [delta-conflict]"
                elif coords.target_addr is None or type(coords.target_addr) is not int:
                    cause += " [target-untyped]"
                else:
                    cause += " [matches-false]"
    else:
        call = block.instrs[index]
        binding = scoped_context.for_callsite(call.addr)
        if binding is None and not scoped_context.universal_transfers:
            cause = "scoped-binding-none"
        else:
            result = prove_scoped_call_stack_position_8616(
                source, block.addr, index, scoped_caller_scope,
                None if binding is None else binding.callee_scope,
                context=scoped_context,
            )
            failure = result.failure
            cause = "scoped-prove-failed failure=%s" % (
                failure.value if failure is not None else "none-proof-none")
    with open(_csi_os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _csi_f:
        _csi_f.write("[pass] CSI refusal site=0x%x cause=%s authority=%s\n"
                     % (site_addr, cause, type(authority).__name__))
        if codegen is not None:
            consumed = getattr(
                codegen, "_inertia_probe_consumed_callsites_8616", None)
            _csi_f.write("[pass] CSI probe-state site=0x%x consumed=%s\n" % (
                site_addr,
                "yes" if isinstance(consumed, frozenset) and site_addr in consumed
                else ("no record=%d" % len(consumed)) if isinstance(consumed, frozenset)
                else "missing"))
            summaries = getattr(
                codegen, "_inertia_callsite_summary_inventory_8616", None)
            if not isinstance(summaries, dict):
                summaries = getattr(codegen, "_inertia_callsite_summaries", None)
            matches = ([
                summary for summary in builtins.iter(summaries.values())
                if getattr(summary, "callsite_addr", None) == site_addr
            ] if isinstance(summaries, dict) else [])
            helper_flags = [bool(getattr(m, "stack_probe_helper", None)) for m in matches]
            alloc_sizes = [getattr(m, "stack_probe_allocation_size", "?") for m in matches]
            _csi_f.write(
                "[pass] CSI summary-state site=0x%x entries=%d helper=%r alloc=%r\n"
                % (site_addr, len(matches), helper_flags, alloc_sizes))


def _csi_binding_probe_8616(reason: object) -> None:
    """Dump one binding-check refusal cause when pass-time diagnostics are on."""
    import os as _bv_os

    if not _bv_os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        return
    try:
        with open(_bv_os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _bv_f:
            _bv_f.write("[pass] BV %s\n" % (reason,))
    except OSError:
        pass


def _csi_publish_context_record_8616(codegen: object, wrappers: object) -> None:
    """Record the markers of this owner's own published call contexts.

    A wrapper whose binding marker equals a recorded publication is this
    owner's authentic output (drift across regeneration included); a marker
    changed after publication mismatches every record and is never
    normalized into a fresh context.
    """
    boundary = cast(typing.Any, codegen)
    prior = getattr(boundary, "_inertia_call_context_publications_8616", None)
    markers = tuple(
        wrapper.tags[CALL_STACK_INPUT_BINDING_TAG_8616]
        for wrapper in iter(wrappers)
        if isinstance(getattr(wrapper, "tags", None), dict)
        and isinstance(wrapper.tags.get(CALL_STACK_INPUT_BINDING_TAG_8616), object)
    )
    merged = tuple(prior) + markers if isinstance(prior, tuple) else markers
    boundary._inertia_call_context_publications_8616 = merged[-256:]


def _csi_contexts_are_authentic_8616(codegen: object, wrappers: object) -> cython.bint:
    """Return whether every wrapper marker equals a recorded publication."""
    prior = getattr(cast(typing.Any, codegen), "_inertia_call_context_publications_8616", None)
    if not isinstance(prior, tuple) or not prior:
        return False
    published = set(prior)
    for wrapper in iter(wrappers):
        marker = wrapper.tags.get(CALL_STACK_INPUT_BINDING_TAG_8616) if isinstance(
            getattr(wrapper, "tags", None), dict) else None
        if marker not in published:
            return False
    return True


def _unwrap_stale_publications_8616(
    function: StackPointerCaptureFunction8616, wrappers: typing.Sequence[c.CMultiStatementExpression],
    value_uses: object, plans: typing.Sequence[_CallPlan8616],
) -> tuple[_CallPlan8616, ...] | None:
    """Unwrap this owner's stale publications to the calls and arguments they retained.

    Every wrapper is a recorded publication. Regeneration may renumber
    temporaries or refine a word prototype without changing the value.
    Each retained call goes back to the arguments the wrapper evaluated —
    the projection the replay uses. The wrapper's argument temporaries are this
    publication's own carriers: their assignments leave with the wrapper, so as
    arguments of the fresh context they would leave the callee reading
    unassigned storage. Returns the plans whose calls are still in the tree,
    each with its retained arguments; ``None`` when a wrapper is not a
    parseable publication, in which case nothing is unwrapped and the caller
    refuses instead.

    Dynamic boundary: a retained call is a third-party angr codegen node, so
    the pass-time trace reads its optional address accessor through getattr.
    """
    unwrap: dict = {}
    # Call node identity -> the arguments its wrapper evaluated.
    originals: dict[int, tuple[c.CExpression, ...]] = {}
    uses = typing.cast(typing.Mapping[int, CallStackValueUse8616], value_uses)
    for wrapper in iter(wrappers):
        layout = call_stack_republication_layout_8616(
            wrapper, value_use=uses.get(id(wrapper), CallStackValueUse8616.UNKNOWN))
        if layout is None:
            return None
        unwrap[id(wrapper)] = layout.call
        originals[id(layout.call)] = layout.original_arguments
    import os as _uw_os

    if _uw_os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(_uw_os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _uw_f:
            for _uw_id, _uw_call in builtins.iter(unwrap.items()):
                _uw_args = tuple(_uw_call.args or ())
                _uw_f.write(
                    "[pass] UW call=0x%x nargs=%d shapes=%s\n"
                    % (getattr(_uw_call, "addr", lambda: 0)() if callable(getattr(_uw_call, "addr", None)) else 0,
                       len(_uw_args),
                       tuple(type(a).__name__ for a in _uw_args[:4])))
    for retained in builtins.iter(unwrap.values()):
        retained.args = list(originals[id(retained)])
    _replace_c_children_8616(
        function.statements,
        lambda node: unwrap.get(id(node), node))
    function.refresh()
    nodes = tuple(_iter_c_nodes_deep_8616(function.statements))
    return tuple(dataclasses.replace(plan, arguments=originals[id(plan.call)])
                 for plan in iter(plans)
                 if any(node is plan.call for node in iter(nodes)))


def _csi_probe_allocation_before_8616(block_instrs: object, index: cython.longlong,
                                      call_addr: object) -> object:
    """Measure the probe allocation from the machine instruction before CALL.

    The lifter expands one machine instruction into several IR rows sharing
    its address, and ``mov ax, N`` sits exactly three bytes before the E8
    CALL, so the scan skips same-address rows and accepts a complete direct
    AX constant assignment at ``call_addr - 3``.
    """
    from inertia.semantics.call_stack_allocation import _constant_ax_write

    prior_index = index - 1
    while prior_index >= 0:
        prior = block_instrs[prior_index]
        if prior.addr is not None and call_addr is not None and operator.eq(prior.addr, call_addr):
            prior_index -= 1
            continue
        if (prior.addr is not None and call_addr is not None
                and operator.eq(prior.addr, call_addr - 3)):
            value = _constant_ax_write(prior)
            if value is not None:
                return value
        return None
    return None


def _outcome(raw: cython.longlong, normalized: cython.longlong, failure: CallStackInputFailure8616 | None = None,
             *, changed: cython.longlong = 0, classified: int | None = None,
             probe_consumed: cython.longlong = 0) -> CallStackInputResult8616:
    """Close one atomic function attempt without claiming partial publication.

    ``probe_consumed`` sites are calls whose contexts the fixed stack-probe
    owner materialized by consuming the call under typed facts; they count
    as normalized facts and as changes of this attempt's census so a
    consumer's tree whose only missing call is a consumed probe verifies as
    materialized, never as silently skipped.
    """
    known = normalized if failure is None else (classified or 0)
    status = CallStackInputStatus8616.REFUSED if failure is not None else (
        CallStackInputStatus8616.MATERIALIZED if changed else CallStackInputStatus8616.STABLE)
    return CallStackInputResult8616(status, CallStackInputStats8616(
        raw, normalized, known, normalized if failure is None else 0,
        max(1, raw) if failure is not None and known else 0, changed,
        max(1, raw) if failure is not None and not known else 0,
        probe_consumed,
    ), failure)


def _failed_collection_outcome_8616(
    sites: list[tuple[IRBlock, int, IRInstr]],
    planned: int,
    probe_consumed: int,
    failure: CallStackInputFailure8616,
) -> CallStackInputResult8616:
    """Report the first failed site after both position proofs have run."""
    # Every earlier site produced a plan or consumed a proven stack probe.
    processed = planned + probe_consumed
    if failure is CallStackInputFailure8616.POSITION_UNPROVEN:
        _report_refused_callee_ir_8616(sites[processed][2])
    _csi_log_8616(f"collect-failure:{failure}", len(sites), planned)
    return _outcome(len(sites), processed, failure)


@cython.ccall
def _plan_failure(call: c.CFunctionCall) -> CallStackInputFailure8616 | None:
    """Require declared storage and transparent argument computations."""
    value_type: object
    argument: object
    if call_stack_value_size_8616(call.type) is None:
        return CallStackInputFailure8616.TYPE_UNPROVEN
    for argument in call.args or []:
        value_type = call_stack_argument_value_type_8616(argument)
        if value_type is None or call_stack_value_size_8616(value_type) in {None, 0}:
            return CallStackInputFailure8616.TYPE_UNPROVEN
        if not call_stack_argument_is_stable_8616(argument) or call_stack_has_runtime_sp_8616(argument):
            return CallStackInputFailure8616.ARGUMENT_EFFECT
    return None


@cython.ccall
def _sp_write(codegen: object, function: StackPointerCaptureFunction8616, entry: c.CVariable,
              offset: cython.longlong) -> c.CAssignment:
    """Delegate the word write, including upper-lane preservation, to its owner."""
    assignment: object
    expression = entry_stack_pointer_projection_8616(entry, offset, codegen)
    assignment = runtime_gp_state_assignment_8616("sp", expression, codegen=codegen, function_addr=function.addr)
    if assignment is None:
        raise PipelineHardError(layer="types:call_stack_inputs", message="Canonical SP state write is unavailable",
                                function_addr=function.addr, details={"offset": offset})
    return assignment


def _existing_bindings_are_current_8616(
    codegen: object, function: StackPointerCaptureFunction8616,
    wrappers: typing.Sequence[c.CMultiStatementExpression], entry: c.CVariable,
    plans: tuple[_CallPlan8616, ...], value_uses: dict[int, CallStackValueUse8616],
) -> cython.bint:
    """Pair each wrapper once by physical callsite, then verify its full binding."""
    remaining = {plan.position.callsite_addr: plan for plan in plans}
    if len(remaining) != len(plans):
        return False
    for wrapper in wrappers:
        marker = wrapper.tags.get(CALL_STACK_INPUT_BINDING_TAG_8616)
        if type(marker) is not CallStackInputBinding8616:
            return False
        position = call_stack_authority_position_8616(marker.authority)
        if position is None:
            return False
        candidate = remaining.pop(position.callsite_addr, None)
        if candidate is None or not _existing_binding_is_current(
            codegen, function, wrapper, entry, candidate.authority,
            value_use=value_uses.get(id(wrapper), CallStackValueUse8616.UNKNOWN),
        ):
            return False
    return not remaining


def _existing_binding_is_current(codegen: object, function: StackPointerCaptureFunction8616,
                                 wrapper: object, entry: c.CVariable, authority: CallStackInputAuthority8616,
                                 *, value_use: CallStackValueUse8616) -> cython.bint:
    """Check the canonical producer layout; validation separately proves equations."""
    layout: object
    position: object
    layout = call_stack_context_layout_8616(wrapper, value_use=value_use)
    if layout is None or operator.ne(layout.marker.authority, authority):
        if layout is None:
            stmts = getattr(wrapper, "stmts", None)
            inner = list(getattr(stmts, "statements", ()) or ()) if stmts is not None else []
            marker_dump = wrapper.tags.get(CALL_STACK_INPUT_BINDING_TAG_8616) if isinstance(
                getattr(wrapper, "tags", None), dict) else None
            _csi_binding_probe_8616(
                "layout-none stmts=%d shapes=%s argc=%d result=%r"
                % (len(inner), tuple(type(s).__name__ for s in inner[:7]),
                   len(getattr(marker_dump, "argument_tmp_ids", ()) or ()),
                   getattr(marker_dump, "result_tmp_id", "?")))
            count = len(getattr(marker_dump, "argument_tmp_ids", ()) or ())
            checklist = []
            checklist.append(("count", len(inner) == count + 3))
            identities = (getattr(marker_dump, "entry_tmp_id", None),
                          *tuple(getattr(marker_dump, "argument_tmp_ids", ()) or ()))
            if getattr(marker_dump, "result_tmp_id", None) is not None:
                identities = identities + (marker_dump.result_tmp_id,)
            checklist.append(("unique", len(set(identities)) == len(identities)))
            pre_ok = count < len(inner) and isinstance(inner[count], c.CAssignment)
            post_ok = len(inner) > 0 and isinstance(inner[-1], c.CAssignment)
            checklist.append(("prepost", pre_ok and post_ok))
            invoked = inner[count + 1] if count + 1 < len(inner) else None
            if getattr(marker_dump, "result_tmp_id", None) is not None:
                is_cas = isinstance(invoked, c.CAssignment) and isinstance(
                    getattr(invoked, "rhs", None), c.CFunctionCall)
                checklist.append(("callincas", is_cas))
                if is_cas:
                    call_node = invoked.rhs
                    checklist.append(("call-args", len(tuple(call_node.args or ()))))
                    lhs_tmp = getattr(getattr(invoked, "lhs", None), "variable", None)
                    expr_tmp = getattr(getattr(wrapper, "expr", None), "variable", None)
                    checklist.append(("lhs-tmp", getattr(lhs_tmp, "tmp_id", None) == marker_dump.result_tmp_id))
                    checklist.append(("expr-tmp", getattr(expr_tmp, "tmp_id", None) == marker_dump.result_tmp_id))
                    checklist.append(("type-eq", operator.eq(
                        getattr(getattr(invoked, "lhs", None), "type", None),
                        getattr(call_node, "type", None))))
            checklist.append(("vuse", value_use is not CallStackValueUse8616.UNKNOWN))
            _csi_binding_probe_8616("layout-checklist %r" % (tuple(checklist),))
        else:
            _csi_binding_probe_8616(
                "authority-neq marker=%s:%r fresh=%s:%r"
                % (type(layout.marker.authority).__name__,
                   layout.marker.authority,
                   type(authority).__name__, authority))
        return False
    position = call_stack_authority_position_8616(authority)
    if position is None:
        _csi_binding_probe_8616("position-none")
        return False
    if not isinstance(entry.variable, SimTemporaryVariable) or operator.ne(layout.marker.entry_tmp_id, entry.variable.tmp_id):
        _csi_binding_probe_8616("entry-tmp-neq marker=%r current=%r"
                                % (layout.marker.entry_tmp_id,
                                   entry.variable.tmp_id
                                   if isinstance(entry.variable, SimTemporaryVariable) else None))
        return False
    pairs = ((layout.pre_write, position.callee_entry_offset), (layout.post_write, position.caller_after_offset))
    for actual, offset in iter(pairs):
        expected = _sp_write(codegen, function, entry, offset)
        if expected is None:
            continue
        if not (_same_c_expression_8616(actual.lhs, expected.lhs)
                and _same_c_expression_8616(actual.rhs, expected.rhs)):
            _csi_binding_probe_8616("sp-write-neq offset=%r lhs=%s rhs=%s"
                                    % (offset,
                                       _same_c_expression_8616(actual.lhs, expected.lhs),
                                       _same_c_expression_8616(actual.rhs, expected.rhs)))
            return False
    return True


def _has_unowned_sp(
    root: object, allowed: object, *, esp_lane_addr: cython.longlong = -1,
    esp_lane_region: cython.longlong = -1, gp_owned_nodes: object = (),
) -> cython.bint:
    """Require all remaining runtime-SP observations to have a proved owner.

    The ownership rule is the contracts owner's
    (``unowned_runtime_sp_observations_8616``), shared with the independent
    validation so neither can be stricter than the other; this gate reports
    the verdict and keeps its focused diagnostics.
    """
    scope = RuntimeSPOwnershipScope8616(esp_lane_addr, esp_lane_region, gp_owned_nodes)
    _usp_unowned = list(unowned_runtime_sp_observations_8616(root, allowed, scope))
    if _usp_unowned:
        import os as _usp_os
        if _usp_os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            _usp_owner = _usp_containing_statement_8616(root, _usp_unowned[0])
            with open(_usp_os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _usp_f:
                for _usp_node in _usp_unowned[:8]:
                    variable = getattr(_usp_node, "variable", None)
                    _usp_f.write(
                        "[pass] USP unowned var=%r category=%r addr=%r off=%r size=%r lane=%d gp-rec=%d gp-hit=%s\n"
                        % (variable, getattr(variable, "category", None),
                           getattr(variable, "addr", None), getattr(variable, "offset", None),
                           getattr(variable, "size", None), esp_lane_addr, len(tuple(gp_owned_nodes)),
                           any(_usp_node is _pinned for _pinned in builtins.iter(gp_owned_nodes))))
                try:
                    _usp_f.write("[pass] USP owner-stmt %s\n"
                                 % (_usp_statement_outline_8616(_usp_owner),))
                except Exception as _usp_exc:
                    _usp_f.write("[pass] USP owner-stmt ERR %s\n" % (type(_usp_exc).__name__,))
        return True
    return False


def _usp_containing_statement_8616(root: object, target: object) -> object:
    """Return the nearest statements-list member containing one node (diag)."""
    for _usp_stmt in builtins.iter(getattr(root, "statements", ()) or ()):
        for _usp_inner in _iter_c_nodes_deep_8616(_usp_stmt):
            if _usp_inner is target:
                return _usp_stmt
    return None


def _usp_statement_outline_8616(statement: object) -> object:
    """Render a short structural outline of one statement (diagnostics)."""
    parts = []
    for _usp_child in builtins.iter(getattr(statement, "statements", ()) or ()):
        _usp_kind = type(_usp_child).__name__
        if _usp_kind == "CAssignment":
            parts.append("CAssignment(%s = %s)" % (
                type(_usp_child.lhs).__name__, type(_usp_child.rhs).__name__))
        else:
            parts.append(_usp_kind)
    return "CStatements[%s]" % (", ".join(parts)[:180],)


@cython.dataclasses.dataclass
class _Locals8616:
    """Function-scoped temporary publication with collision-free native IDs."""

    codegen: object
    function: StackPointerCaptureFunction8616
    next_identity: cython.longlong

    @cython.ccall
    def create(self, type_: SimType) -> c.CVariable:
        """Allocate exactly the declared C value storage and type."""
        actual_type: object
        size: object
        size = call_stack_value_size_8616(type_)
        if size is None or size == 0:
            raise PipelineHardError(layer="types:call_stack_inputs", message="Preflight lost a declared temporary type",
                                    function_addr=self.function.addr)
        temporary = SimTemporaryVariable(self.next_identity, size)
        self.next_identity += 1
        value = c.CVariable(temporary, variable_type=type_, codegen=self.codegen)
        actual_type = value.type
        assert actual_type is not None
        self.function.variables_in_use[temporary] = value
        self.function.variable_manager.set_variable_type(temporary, actual_type)
        return value


@cython.ccall
def _temporary_identity_8616(value: c.CVariable) -> cython.longlong:
    """Retain the declared storage identity guaranteed by the local factory."""
    variable = value.variable
    assert isinstance(variable, SimTemporaryVariable)
    return cast(int, variable.tmp_id)


def _materialize_context(codegen: object, function: StackPointerCaptureFunction8616, plan: _CallPlan8616,
                         entry: c.CVariable, locals_: _Locals8616) -> c.CMultiStatementExpression:
    """Evaluate arguments, enter the callee, invoke once, then restore continuation."""
    argument_type: object
    result: object
    argument: object
    statements: list[object] = []
    arguments = []
    for argument in plan.arguments:
        argument_type = call_stack_argument_value_type_8616(argument)
        assert argument_type is not None
        temporary = locals_.create(argument_type)
        statements.append(c.CAssignment(temporary, argument, codegen=codegen))
        arguments.append(temporary)
    statements.append(_sp_write(codegen, function, entry, plan.position.callee_entry_offset))
    plan.call.args = arguments
    if call_stack_value_size_8616(plan.call.type) == 0 or plan.value_use is CallStackValueUse8616.DISCARDED:
        statements.append(plan.call)
        result = None
        word = SimTypeNum(32, False)
        expression: c.CExpression = CSemanticCast8616(word, SimTypeBottom(label="void"),
                                c.CConstant(0, word, codegen=codegen), codegen=codegen)
    else:
        result = locals_.create(plan.call.type)
        statements.append(c.CAssignment(result, plan.call, codegen=codegen))
        expression = result
    statements.append(_sp_write(codegen, function, entry, plan.position.caller_after_offset))
    assert isinstance(entry.variable, SimTemporaryVariable)
    marker = CallStackInputBinding8616(plan.authority, entry.variable.tmp_id,
        tuple(_temporary_identity_8616(item) for item in iter(arguments)), _temporary_identity_8616(result) if result is not None else None)
    return c.CMultiStatementExpression(c.CStatements(statements, codegen=codegen), expression,
        codegen=codegen, tags={CALL_STACK_INPUT_BINDING_TAG_8616: marker})


@cython.ccall
def discard_call_context_result_8616(wrapper: object, codegen: object) -> cython.bint:
    """Drop the result one published call context saved, in place.

    A context that saved its call's result although no caller observes it
    keeps every argument evaluation and both SP writes: only the saved result
    goes. The capture assignment becomes the standalone call, the context's
    value becomes the discarded ``(void)0`` of a context materialized without
    a result, and its binding marker names no result temporary, so the layout
    contract reads the context exactly as it reads a discarded one. The new
    marker is recorded as this owner's publication. A context that saved no
    result, or any other shape, refuses and changes nothing.
    """
    call: object
    marker: object
    published: object
    saved: object
    statements: list[object]
    word = SimTypeNum(32, False)
    saved = saved_call_context_result_8616(wrapper)
    if saved is None or not isinstance(wrapper, c.CMultiStatementExpression):
        return False
    marker, call = saved[0], saved[2]
    # The statement list changes in place: the context keeps its node identity,
    # so every holder of the published context still holds the live one.
    statements = list(wrapper.stmts.statements)
    statements[len(marker.argument_tmp_ids) + 1] = call
    wrapper.stmts.statements = statements
    wrapper.expr = CSemanticCast8616(
        word, SimTypeBottom(label="void"), c.CConstant(0, word, codegen=wrapper.codegen),
        codegen=wrapper.codegen,
    )
    published = dataclasses.replace(marker, result_tmp_id=None)
    wrapper.tags = {**wrapper.tags, CALL_STACK_INPUT_BINDING_TAG_8616: published}
    _csi_publish_context_record_8616(codegen, (wrapper,))
    return True


def _checked_capture_positions_8616(
    capture: EntryStackPointerCaptureObservation8616 | None,
    source: IRFunctionArtifact,
    context: ScopedCallStackContext8616 | None,
    caller: Real16InvocationDomain8616 | None,
) -> dict[tuple[int, int], ScopedCallPositionAuthority8616]:
    """Index scoped positions authenticated by this lowering's capture observation only."""
    checked: dict[tuple[int, int], ScopedCallPositionAuthority8616] = {}
    if capture is None or context is None or caller is None:
        return checked
    for use in capture.uses:
        if type(use) is not ScopedCallPositionAuthority8616:
            continue
        result = use.result
        if result.artifact is source and result.context is context and result.caller_scope is caller:
            checked[(result.block_addr, result.instruction_index)] = use
    return checked


@cython.ccall
def _site_authority_8616(
    source: IRFunctionArtifact, block: IRBlock, index: cython.longlong,
    scoped_context: ScopedCallStackContext8616 | None,
    scoped_caller_scope: Real16InvocationDomain8616 | None,
    checked: ScopedCallPositionAuthority8616 | None,
) -> CallStackInputAuthority8616 | None:
    """Authenticate one CALL's position under universal or scoped evidence.

    Under a context, a bound callsite proves through its scoped carrier and
    any other callsite only under the context's universal-transfer policy,
    on the scoped solve either way; a complete context refuses an unbound
    callsite here and the gate keeps its universal refusal.
    """
    binding: object
    if scoped_context is None:
        return prove_call_stack_position_8616(source, block.addr, index).proof
    call = block.instrs[index]
    binding = scoped_context.for_callsite(call.addr)
    if binding is None and not scoped_context.universal_transfers:
        return None
    if (checked is not None and checked.result.call is call and not scoped_context.expired_8616
            and checked.result.carrier is (None if binding is None else binding.carrier)
            and checked.result.callee_scope is (None if binding is None else binding.callee_scope)):
        return checked
    result = prove_scoped_call_stack_position_8616(
        source, block.addr, index, scoped_caller_scope,
        None if binding is None else binding.callee_scope,
        context=scoped_context,
    )
    if result.failure is not None or result.proof is None:
        return None
    return ScopedCallPositionAuthority8616(result)


def _bind_site_callee_from_ledger_8616(
    codegen: object, call: c.CFunctionCall, callsite_addr: cython.longlong,
) -> cython.bint:
    """Bind the CLI ledger callee for the position authority's site.

    The declared lane resolves ``callee_func`` only for constant call-target
    expressions, so a structured call can reach this gate unbound even though
    the position authority just proved its site. The CLI ``_call_sites``
    ledger on the current decompile function (callsite -> (target, return))
    is written from the same decoded CALL heads the authority proves against,
    so a ledger hit at the authority's own site is that proof's target
    binding, not a guess: attach the knowledge-base Function without creating
    one and bind the project on the private slot the universal target
    resolver's identity check reads. Everything here is an angr/dynamic
    boundary object (codegen, function manager, KB callee), hence the
    attribute probes; a missing ledger entry, KB function or writable slot
    leaves the call unbound and the identity check refuses unchanged.
    """
    project = getattr(codegen, "project", None)
    function = getattr(project, "_inertia_current_decompile_function_8616", None)
    call_sites = getattr(function, "_call_sites", None)
    if function is None or not isinstance(call_sites, dict):
        return False
    if callsite_addr not in call_sites:
        return False
    entry = call_sites[callsite_addr]
    if not isinstance(entry, tuple) or len(entry) < 1 or not isinstance(entry[0], int):
        return False
    kb_functions = getattr(
        getattr(getattr(function, "_function_manager", None), "_kb", None),
        "functions", None)
    if kb_functions is None:
        return False
    callee = kb_functions.function(addr=entry[0], create=False)
    if callee is None or not isinstance(getattr(callee, "addr", None), int):
        return False
    try:
        callee._project = project
    except AttributeError:
        return False
    call.callee_func = callee
    return True


@cython.ccall
def _consumed_probe_callsites_8616(codegen: object) -> frozenset:
    """Read the fixed stack-probe owner's record of consumed callsites.

    The probe-frame lowerer removes probe call statements only under typed
    facts (closed raw/classified/materialized census) and publishes the exact
    removed callsite addresses on the codegen carrier
    (``_inertia_probe_consumed_callsites_8616``). A site in that record has
    no structured call by design; an absent record is an empty census. A
    malformed record is a broken owned contract and must not silently
    authorize skipping any site.
    """
    record = getattr(codegen, "_inertia_probe_consumed_callsites_8616", None)
    if record is None:
        return frozenset()
    if not isinstance(record, frozenset):
        raise TypeError("consumed probe-callsite record must be a frozenset")
    return record


def _call_arguments_8616(
    codegen: object, call: c.CFunctionCall, block: IRBlock, nodes: tuple[object, ...],
    position: CallStackPosition8616, scoped_context: ScopedCallStackContext8616 | None,
) -> tuple[object, ...]:
    """Project proved bytes before capturing outgoing stack carriers in temporaries."""
    if call.callee_func is None:
        return tuple(call.args or ())
    partial = project_call_stack_byte_arguments_8616(codegen, call, block, position)
    if partial:
        return partial
    if call.args or scoped_context is None:
        return tuple(call.args or ())
    summary = callsite_summary_inventory_8616(codegen).get(position.callsite_addr)
    if summary is None:
        return ()
    return project_call_stack_word_arguments_8616(codegen, call, nodes, position, summary) or ()


@cython.ccall
def _collect_plans_8616(
    codegen: object, source: IRFunctionArtifact, nodes: tuple[object, ...],
    sites: list[tuple[IRBlock, int, IRInstr]],
    value_uses: dict[int, CallStackValueUse8616],
    scoped_context: ScopedCallStackContext8616 | None,
    scoped_caller_scope: Real16InvocationDomain8616 | None,
    capture: EntryStackPointerCaptureObservation8616 | None = None,
) -> tuple[tuple[_CallPlan8616, ...], CallStackInputFailure8616 | None, cython.longlong]:
    """Require a complete function-wide set of source- and type-bound calls.

    A source CALL site whose structured call was consumed by the fixed
    stack-probe owner (typed record on the codegen) is counted as consumed
    rather than refused — its frame was already materialized by that owner's
    closed census. Any other unmatched site still refuses.
    """
    authority: object
    failure: object
    position: object
    value_use: object
    block: IRBlock
    index: int
    instruction: IRInstr
    plans: list[_CallPlan8616] = []
    probe_consumed: cython.longlong = 0
    consumed = _consumed_probe_callsites_8616(codegen)
    checked = _checked_capture_positions_8616(capture, source, scoped_context, scoped_caller_scope)
    for block, index, instruction in sites:
        if instruction.addr is None:
            return tuple(plans), CallStackInputFailure8616.CALL_IDENTITY, probe_consumed
        matches = [node for node in iter(nodes) if isinstance(node, c.CFunctionCall)
                   and operator.eq(structured_callsite_addr_8616(node), instruction.addr)]
        if len(matches) != 1:
            if operator.contains(consumed, instruction.addr):
                probe_consumed += 1
                continue
            return tuple(plans), CallStackInputFailure8616.CALL_IDENTITY, probe_consumed
        authority = _site_authority_8616(
            source, block, index, scoped_context, scoped_caller_scope, checked.get((block.addr, index)))
        position = None if authority is None else call_stack_authority_position_8616(authority)
        if (
            position is not None
            and index > 0
            and _csi_probe_allocation_before_8616(
                block.instrs, index, instruction.addr) is not None
            and is_x86_16_registered_stack_probe_target_8616(
                getattr(getattr(codegen, "project", None), "arch", None),
                position.target_addr)
        ):
            # A regenerated tree restores the probe call from lifted facts
            # while the fresh codegen lost the probe owner's consumed record;
            # the proven target is a registered stack-probe helper with the
            # caller-measured constant allocation, so the probe lowerer's
            # removal contract owns this call and no wrapper may claim it.
            probe_consumed += 1
            continue
        if authority is None or position is None:
            _csi_refusal_detail_8616(
                source, instruction.addr, scoped_context,
                scoped_caller_scope, block, index, authority, codegen)
            return tuple(plans), CallStackInputFailure8616.POSITION_UNPROVEN, probe_consumed
        call = matches[0]
        if call.callee_func is None:
            _bind_site_callee_from_ledger_8616(codegen, call, instruction.addr)
        if operator.ne(direct_call_target_8616(codegen, call), position.target_addr):
            return tuple(plans), CallStackInputFailure8616.CALL_IDENTITY, probe_consumed
        failure = _plan_failure(call)
        if failure is not None:
            return tuple(plans), failure, probe_consumed
        value_use = value_uses.get(id(call), CallStackValueUse8616.UNKNOWN)
        if value_use is CallStackValueUse8616.UNKNOWN:
            return tuple(plans), CallStackInputFailure8616.RESULT_USE_UNPROVEN, probe_consumed
        if value_use is CallStackValueUse8616.VALUE and call_stack_value_size_8616(call.type) == 0:
            return tuple(plans), CallStackInputFailure8616.TYPE_UNPROVEN, probe_consumed
        arguments = _call_arguments_8616(codegen, call, block, nodes, position, scoped_context)
        plans.append(_CallPlan8616(call, authority, arguments, value_use))
    return tuple(plans), None, probe_consumed


def _rescue_unproven_positions_8616(
    request: ExitStack,
    codegen: object, source: IRFunctionArtifact, nodes: tuple[object, ...],
    sites: list[tuple[IRBlock, int, IRInstr]], value_uses: dict[int, CallStackValueUse8616],
    plans: tuple[_CallPlan8616, ...], failure: CallStackInputFailure8616 | None, probe_consumed: cython.longlong,
) -> tuple[ScopedCallStackContext8616 | None, Real16InvocationDomain8616 | None, tuple[_CallPlan8616, ...], CallStackInputFailure8616 | None, cython.longlong]:
    """Collect the plans again under the rescue overlay a declared-lane codegen can build.

    The result is ``(context, caller scope, plans, failure, consumed)``. The
    rescue runs only under a configured budget and keeps the overlay only
    when every CALL proves under it; otherwise the inputs come back
    unchanged, so the universal refusal stands and nothing retries.
    """
    budget: cython.double
    expired: object
    overlay: object
    budget = rescue_budget_seconds_8616()
    if budget <= 0.0:
        _csi_log_8616("rescue-disabled", len(sites), len(plans))
        return None, None, plans, failure, probe_consumed
    overlay = rescue_scoped_call_overlay_8616(codegen, source, budget=budget)
    if overlay is None:
        _csi_log_8616("rescue-unavailable", len(sites), len(plans))
        return None, None, plans, failure, probe_consumed
    # The universal attempt had no scoped dependencies. Start their
    # lifetime only after rescue and keep it through capture preparation.
    _enter_call_dependency_request_8616(request)
    plans, failure, probe_consumed = _collect_plans_8616(
        codegen, source, nodes, sites, value_uses, overlay.context, overlay.caller_scope)
    expired = overlay.context.expired_8616
    if failure is not None:
        retain_scoped_call_rescue_attempt_8616(codegen, ScopedCallRescueAttempt8616(
            source,
            ScopedCallRescueStatus8616.EXPIRED if expired else ScopedCallRescueStatus8616.REFUSED,
            failure,
        ))
        _csi_log_8616("rescue:%s%s" % (failure, " deadline" if expired else ""),
                      len(sites), len(plans))
        return None, None, plans, failure, probe_consumed
    retain_scoped_call_overlay_8616(codegen, overlay)
    _csi_log_8616("rescue:None", len(sites), len(plans))
    return overlay.context, overlay.caller_scope, plans, failure, probe_consumed


def _enter_call_dependency_request_8616(request: ExitStack) -> None:
    """Share dependency proofs within one lowering, inheriting any outer limits."""
    # Deferred: the traversal owner imports this package's IR consumers lazily.
    from inertia.ir.native_import_surface_cache import native_import_request_8616
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    request.enter_context(native_import_request_8616())
    request.enter_context(declared_entry_dependency_traversal_scope_8616())


def lower_call_stack_inputs_8616(
    codegen: object,
    *,
    scoped_context: ScopedCallStackContext8616 | None = None,
    scoped_caller_scope: Real16InvocationDomain8616 | None = None,
) -> CallStackInputResult8616 | None:
    """Preflight the entire function, keeping unknown input trees unchanged.

    Without scoped inputs the universal position proof applies first. When
    it refuses positions, a codegen that carries a proven conditional
    declared entry may rescue the function: the overlay built from its
    retained call records is retained again on that codegen and every later
    call without explicit inputs reuses it while it names the same source.
    With explicit scoped inputs, every source CALL must authenticate through
    the offered context and caller domain before any argument, temporary or
    AST change — scoped evidence is never projected through the universal
    path.

    A lowering that proves positions under scoped inputs is one declared-entry
    dependency request. Explicit scoped inputs start it before capture
    revalidation. A rescued lowering starts it after acquiring the overlay
    and shares it across planning and capture. A universal lowering that
    needs no rescue opens no dependency request.
    """
    source = current_call_stack_source_8616(codegen)
    scoped_context, scoped_caller_scope = effective_scoped_call_inputs_8616(
        codegen, source, scoped_context, scoped_caller_scope)
    with ExitStack() as request:
        if scoped_context is not None:
            _enter_call_dependency_request_8616(request)
        return _lower_call_stack_inputs_under_request_8616(
            request, codegen, scoped_context, scoped_caller_scope)


def _lower_call_stack_inputs_under_request_8616(
    request: ExitStack,
    codegen: object,
    scoped_context: ScopedCallStackContext8616 | None,
    scoped_caller_scope: Real16InvocationDomain8616 | None,
) -> CallStackInputResult8616 | None:
    """The lowering body under already resolved scoped inputs."""
    capture: EntryStackPointerCaptureObservation8616 | None
    captured: object
    failure: object
    function: object
    source: object
    import time as _ph_time

    _ph_enter = _ph_time.perf_counter()
    function = cast(_CodegenBindings8616, codegen).cfunc
    source = current_call_stack_source_8616(codegen)
    if function is None or source is None:
        return None
    sites = [(block, index, instruction) for block in iter(source.blocks) for index, instruction in builtins.iter(enumerate(block.instrs))
             if instruction.op == "CALL"]
    if not sites:
        return None
    nodes = tuple(_iter_c_nodes_deep_8616(function.statements))
    wrappers = [node for node in iter(nodes) if isinstance(node, c.CMultiStatementExpression)
                and CALL_STACK_INPUT_BINDING_TAG_8616 in node.tags]
    if wrappers and getattr(cast(typing.Any, codegen),
                            "_inertia_last_entry_capture_marker_8616", None) is None:
        # A fresh codegen loses the capture marker attr; the wrappers retain
        # their proven authorities, so the marker is reconstructed from them
        # and the revalidate republish re-proves every use against the
        # current source before the capture counts.
        marker_uses = tuple(
            wrapper.tags[CALL_STACK_INPUT_BINDING_TAG_8616].authority
            for wrapper in iter(wrappers)
            if getattr(wrapper.tags.get(CALL_STACK_INPUT_BINDING_TAG_8616), "authority", None) is not None
        )
        if marker_uses:
            cast(typing.Any, codegen)._inertia_last_entry_capture_marker_8616 = (
                EntryStackPointerCapture8616(function.addr, marker_uses))
    wrapper_entry_tmp = min(
        (wrapper.tags[CALL_STACK_INPUT_BINDING_TAG_8616].entry_tmp_id
         for wrapper in iter(wrappers)
         if getattr(wrapper.tags.get(CALL_STACK_INPUT_BINDING_TAG_8616), "entry_tmp_id", None) is not None),
        default=-1)
    capture = revalidate_entry_stack_pointer_capture_8616(
        codegen, source, scoped_context=scoped_context,
        scoped_caller_scope=scoped_caller_scope,
        preferred_tmp_id=wrapper_entry_tmp)
    allowed = (tuple((capture.assignment,)) if capture is not None else tuple(())) + tuple(wrappers)
    sp_scope = runtime_sp_ownership_scope_8616(codegen, function.addr, capture)
    if _has_unowned_sp(
        function.statements, allowed,
        esp_lane_addr=sp_scope.esp_lane_addr, esp_lane_region=sp_scope.esp_lane_region,
        gp_owned_nodes=sp_scope.gp_owned_nodes,
    ):
        _csi_log_8616("unowned-sp", len(sites), 0)
        return _outcome(len(sites), 0, CallStackInputFailure8616.UNOWNED_SP_USE)
    import time as _ph_time

    _ph_t0 = _ph_time.perf_counter()
    _ph_pre = _ph_t0 - _ph_enter
    _ph_collect = 0.0
    _ph_capture = 0.0
    _ph_material = 0.0
    value_uses = call_stack_value_uses_8616(function.statements)
    plans, failure, probe_consumed = _collect_plans_8616(
        codegen, source, nodes, sites, value_uses, scoped_context, scoped_caller_scope, capture if wrappers else None)
    _ph_collect = _ph_time.perf_counter() - _ph_t0
    if failure is CallStackInputFailure8616.POSITION_UNPROVEN and scoped_context is None:
        # Universal first: only a refused universal proof asks the declared
        # lane for a rescue, and only a complete one changes the outcome.
        (scoped_context, scoped_caller_scope, plans, failure, probe_consumed,
         ) = _rescue_unproven_positions_8616(
            request, codegen, source, nodes, sites, value_uses, plans, failure, probe_consumed)
        _ph_collect = _ph_time.perf_counter() - _ph_t0
    if failure is not None:
        return _failed_collection_outcome_8616(sites, len(plans), probe_consumed, failure)
    if not plans and probe_consumed == len(sites):
        # Every source CALL site was consumed by the fixed stack-probe owner
        # under its closed typed census: nothing remains to wrap and no entry
        # capture is needed, so the census verifies as materialized without
        # attempting (and failing) a capture that has no uses.
        _csi_log_8616("all-consumed", len(sites), 0)
        return _outcome(len(sites), probe_consumed, None,
                        changed=probe_consumed, classified=probe_consumed,
                        probe_consumed=probe_consumed)
    if wrappers:
        valid = capture is not None and operator.eq(len(wrappers), len(plans))
        _csi_binding_probe_8616("pre-condition capture=%s wrappers=%d plans=%d"
                                % (capture is not None, len(wrappers), len(plans)))
        if valid and capture is not None:
            valid = _existing_bindings_are_current_8616(
                codegen, function, wrappers, capture.value, plans, value_uses)
        _csi_log_8616("binding-valid=%s" % valid, len(sites), len(plans))
        if valid:
            return _outcome(len(sites), len(plans) + probe_consumed, None,
                            classified=len(plans) + probe_consumed, probe_consumed=probe_consumed)
        if (
            capture is not None
            and operator.eq(len(wrappers), len(plans))
            and _csi_contexts_are_authentic_8616(codegen, wrappers)
        ):
            # Replay only authenticated publications whose full layout still
            # binds their arguments. Build new temporaries from current types
            # and re-prove each plan against the current entry capture.
            unwrapped = _unwrap_stale_publications_8616(function, wrappers, value_uses, plans)
            if unwrapped is not None:
                plans = unwrapped
                wrappers = []
        if wrappers:
            return _outcome(len(sites), len(plans) + probe_consumed,
                            CallStackInputFailure8616.INVALID_BINDING,
                            classified=len(plans) + probe_consumed, probe_consumed=probe_consumed)
    _ph_cap_t = _ph_time.perf_counter()
    captured = prepare_entry_stack_pointer_capture_8616(
        codegen, source, tuple(plan.authority for plan in iter(plans)),
        scoped_context=scoped_context,
        scoped_caller_scope=scoped_caller_scope)
    _ph_capture = _ph_time.perf_counter() - _ph_cap_t
    if captured is None or captured.failure is not None or captured.value is None:
        _csi_log_8616("entry-capture-fail", len(sites), len(plans))
        return _outcome(len(sites), len(plans) + probe_consumed, CallStackInputFailure8616.ENTRY_CAPTURE,
                        classified=len(plans) + probe_consumed, probe_consumed=probe_consumed)
    used = [node.variable.tmp_id for node in builtins.iter(_iter_c_nodes_deep_8616(function.statements))
            if isinstance(node, c.CVariable) and isinstance(node.variable, SimTemporaryVariable)]
    used.extend(var.tmp_id for var in iter(function.variables_in_use) if isinstance(var, SimTemporaryVariable))
    locals_ = _Locals8616(codegen, function, max(used, default=-1) + 1)
    replacements = {id(plan.call): _materialize_context(codegen, function, plan, captured.value, locals_) for plan in iter(plans)}
    opaque_ids = {id(value) for value in builtins.iter(replacements.values())}
    _replace_c_children_8616(function.statements, lambda node: replacements.get(id(node), node),
                           should_process_child=lambda node, _field: id(node) not in opaque_ids)
    function.refresh()
    _ph_material = _ph_time.perf_counter() - _ph_cap_t - _ph_capture
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _ph_f:
            _ph_f.write("[pass] PH sites=%d pre=%.2f collect=%.2f capture=%.2f post=%.2f\n"
                        % (len(sites), _ph_pre, _ph_collect, _ph_capture, _ph_material))
    _csi_publish_context_record_8616(codegen, tuple(replacements.values()))
    _csi_log_8616("materialized", len(sites), len(plans))
    return _outcome(len(sites), len(plans) + probe_consumed,
                    changed=len(plans) + probe_consumed + captured.changed_count,
                    probe_consumed=probe_consumed)


@cython.ccall
def apply_call_stack_input_lowering_8616(
    codegen: object,
    *,
    scoped_context: ScopedCallStackContext8616 | None = None,
    scoped_caller_scope: Real16InvocationDomain8616 | None = None,
) -> CallStackInputResult8616 | None:
    """Publish the real outcome and fail loudly for classified unmaterialized calls."""
    result: object
    result = lower_call_stack_inputs_8616(
        codegen, scoped_context=scoped_context, scoped_caller_scope=scoped_caller_scope)
    cast(_CodegenBindings8616, codegen)._inertia_call_stack_input_lowering_8616 = result
    if result is not None and result.stats.classified_fact_count > 0 and result.stats.materialized_count == 0:
        raise PipelineHardError(layer="types:call_stack_inputs", message="Proved call inputs were not materialized", details=result.to_dict())
    return result
