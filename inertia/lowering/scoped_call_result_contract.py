"""Prove the word result of a bound call through its terminal callback.

Layer: Lowering.
Responsibility: project a scoped scalar call contract from admitted native
call effects and terminal result storage, without changing global prototypes.
"""

from __future__ import annotations

from inertia.alias.scoped_call_stack_context import ScopedCallEntryBinding8616
from inertia.ir.real16_invocation_domain import Real16InvocationDomain8616
from inertia.semantics.terminal_call_paths import (
    TerminalCallPathStatus8616,
    angr_terminal_call_path_callbacks_8616,
    prove_terminal_call_path_8616,
    terminal_call_path_has_no_bypass_8616,
)
from inertia.semantics.terminal_return_storage import TerminalReturnStorage8616, terminal_return_storage_8616

from .terminal_call_return_types import CalleeResultContract8616


def scoped_call_result_contract_8616(
    binding: ScopedCallEntryBinding8616,
    caller_scope: Real16InvocationDomain8616,
) -> CalleeResultContract8616:
    """Classify a word result only under the exact caller and callee domains."""
    carrier = binding.carrier
    scope = binding.callee_scope
    effect = carrier.effect
    if effect is None or not carrier.complete_for(caller_scope, scope):
        return CalleeResultContract8616.UNKNOWN
    body = effect.body
    if body is None or body.coverage is None or len(body.return_transfers) != 1:
        return CalleeResultContract8616.UNKNOWN
    coverage = body.coverage
    return_block, _delta = body.return_transfers[0]
    callbacks = angr_terminal_call_path_callbacks_8616(effect.project, coverage.boundary)
    for proof in body.call_preservations:
        if proof.caller is not coverage or proof.indirect_target is None or not proof.complete_for(scope):
            continue
        terminal = prove_terminal_call_path_8616(proof.callsite_addr, callbacks)
        if terminal.status is not TerminalCallPathStatus8616.PROVEN or terminal.path_block_addrs[-1:] != (return_block,):
            continue
        if not terminal_call_path_has_no_bypass_8616(terminal, callbacks):
            continue
        leaf = proof.callee.coverage
        if leaf.complete and terminal_return_storage_8616(effect.project, leaf.boundary) is TerminalReturnStorage8616.AX:
            return CalleeResultContract8616.VALUE
    return CalleeResultContract8616.UNKNOWN
