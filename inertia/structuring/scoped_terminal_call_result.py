"""Replay terminal call capture under the retained invocation scope.

Layer: Structuring.
Responsibility: offer the scope-bound callee result to the existing terminal
capture owner and rebuild its proven stack wrapper around the captured value.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Protocol, cast

from angr.analyses.decompiler.structured_codegen.c import CFunctionCall

from inertia.lowering.call_stack_input_contracts import current_call_stack_source_8616, direct_call_target_8616
from inertia.lowering.call_stack_input_replay import run_call_stack_input_aware_lowering_8616
from inertia.lowering.scoped_call_overlay import retained_scoped_call_overlay_8616
from inertia.lowering.scoped_call_result_contract import scoped_call_result_contract_8616
from inertia.lowering.terminal_call_return_types import CalleeResultContract8616
from inertia.semantics.caller_return_use_contracts import CallerReturnUseVerdict8616
from inertia.semantics.callsite_summary import structured_callsite_addr_8616

from .return_chains import (
    TerminalCallResultReturnCallbacks8616,
    TerminalCallResultReturnStats8616,
    TerminalCallResultReturnStatus8616,
    materialize_terminal_call_result_return_8616,
)
from .terminal_call_result_capture import has_empty_terminal_return_8616


class _FunctionBody8616(Protocol):
    """The current structured function body provided by angr codegen."""

    statements: object


class _Codegen8616(Protocol):
    """The angr function boundary used by the replay consumer."""

    cfunc: _FunctionBody8616


def materialize_scoped_terminal_call_result_8616(
    codegen: object,
    caller_use: CallerReturnUseVerdict8616,
    callbacks: TerminalCallResultReturnCallbacks8616,
) -> TerminalCallResultReturnStats8616 | None:
    """Make the scoped word result available while re-proving the enclosing call context."""
    if caller_use is not CallerReturnUseVerdict8616.USED:
        return None
    source = current_call_stack_source_8616(codegen)
    if source is None:
        return None
    overlay = retained_scoped_call_overlay_8616(codegen, source)
    if overlay is None:
        return None
    function = cast(_Codegen8616, codegen).cfunc
    if not has_empty_terminal_return_8616(function.statements):
        return None
    result: TerminalCallResultReturnStats8616 | None = None

    def call_contract(call: CFunctionCall) -> CalleeResultContract8616:
        """Offer a scoped result only for the same physical callsite and target."""
        contract = callbacks.call_result_contract(call)
        if contract is not CalleeResultContract8616.UNKNOWN:
            return contract
        binding = overlay.context.for_callsite(structured_callsite_addr_8616(call))
        effect = binding.carrier.effect if binding is not None else None
        if binding is None or effect is None or direct_call_target_8616(codegen, call) != effect.target_addr:
            return contract
        return scoped_call_result_contract_8616(binding, overlay.caller_scope)

    def capture() -> bool:
        """Capture the original unwrapped call inside the replay transaction."""
        nonlocal result
        result = materialize_terminal_call_result_return_8616(
            function.statements, codegen, caller_use=caller_use,
            callbacks=replace(callbacks, call_result_contract=call_contract),
        )
        return result.status is TerminalCallResultReturnStatus8616.MATERIALIZED

    run_call_stack_input_aware_lowering_8616(
        codegen, capture, scoped_context=overlay.context, scoped_caller_scope=overlay.caller_scope,
    )
    return result
