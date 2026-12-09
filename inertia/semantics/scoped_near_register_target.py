"""Bind an exact register CALL to its authenticated native call-row state.

Layer: Semantics.
Responsibility: retain a source-bound CS:IP target under a single invocation
scope, together with the exact native register operand supporting it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING

from inertia.frontend.x86_16.control_coordinates import ControlWidth, concrete_loader_control_address
from inertia.frontend.x86_16.near_register_call import unprefixed_near_word_call_register_8616

if TYPE_CHECKING:
    from inertia.ir.real16_invocation_domain import Real16InvocationDomain8616


class ScopedNearRegisterTargetFailure8616(StrEnum):
    """Refusal causes at the native register-CALL evidence boundary."""

    INVOCATION = "invocation"
    NATIVE_BYTES = "native_bytes"
    REGISTER_FORM = "register_form"
    CONTROL_STATE = "control_state"


@dataclass(frozen=True)
class ScopedNearRegisterTarget8616:
    """One exact operand and target under the retained caller invocation."""

    scope: Real16InvocationDomain8616 = field(compare=False, repr=False)
    callsite_addr: int
    encoded: bytes
    register: str
    selector: int
    offset: int
    target_addr: int

    def complete_for(self, scope: Real16InvocationDomain8616) -> bool:
        """Require the same scope and a freshly recovered identical target."""
        return scope is self.scope and prove_scoped_near_register_target_8616(scope) == self


def prove_scoped_near_register_target_8616(
    scope: Real16InvocationDomain8616,
) -> ScopedNearRegisterTarget8616 | ScopedNearRegisterTargetFailure8616:
    """Read the current CALL bytes and bind the encoded GP word to CS:IP."""
    from inertia.ir.real16_invocation_domain import Real16InvocationDomain8616

    if type(scope) is not Real16InvocationDomain8616 or not scope.complete or scope.callsite_memory is None:
        return ScopedNearRegisterTargetFailure8616.INVOCATION
    # angr owns the loader and its dynamic mapped-memory interface.
    try:
        encoded = bytes(scope.project.loader.memory.load(scope.callsite_addr, 2))
    except (AttributeError, KeyError):
        return ScopedNearRegisterTargetFailure8616.NATIVE_BYTES
    register = unprefixed_near_word_call_register_8616(encoded)
    # The call row observes SP after the return word was pushed.
    if register is None or register == "sp":
        return ScopedNearRegisterTargetFailure8616.REGISTER_FORM
    state = dict(scope.callsite_call_state)
    selector, offset = state.get("cs"), state.get("ip")
    if not (type(selector) is int and 0 <= selector <= 0xFFFF
            and type(offset) is int and 0 <= offset <= 0xFFFF):
        return ScopedNearRegisterTargetFailure8616.CONTROL_STATE
    if state.get(register) != offset:
        return ScopedNearRegisterTargetFailure8616.CONTROL_STATE
    target_addr = concrete_loader_control_address(selector, offset, ControlWidth.WORD)
    return ScopedNearRegisterTarget8616(
        scope, scope.callsite_addr, encoded, register, selector, offset, target_addr,
    )
