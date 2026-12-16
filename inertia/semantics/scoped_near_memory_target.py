"""Bind a segmented indirect near call to the current invocation's fetched word.

Layer: Semantics.
Responsibility: consume the pre-push operand from replayed native CALL effects.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, cast

from inertia.frontend.x86_16.control_coordinates import ControlWidth, concrete_loader_control_address
from inertia.frontend.x86_16.near_memory_call import NearMemoryCall8616, read_near_memory_call_8616

if TYPE_CHECKING:
    from angr import Project

    from inertia.ir.real16_invocation_domain import Real16InvocationDomain8616


class ScopedNearMemoryTargetFailure8616(StrEnum):
    """Reason a memory-indirect target cannot be consumed."""

    INVOCATION = "invocation"
    NATIVE_BYTES = "native_bytes"
    MEMORY_FORM = "memory_form"
    CONTROL_STATE = "control_state"


@dataclass(frozen=True)
class ScopedNearMemoryTarget8616:
    """One native memory operand and its transferred CS:IP in one invocation."""

    scope: Real16InvocationDomain8616 = field(compare=False, repr=False)
    callsite_addr: int
    operand: NearMemoryCall8616
    selector: int
    offset: int
    target_addr: int

    @property
    def encoded(self) -> bytes:
        """Expose the exact CALL bytes, including the segment override."""
        return self.operand.encoded

    def complete_for(self, scope: Real16InvocationDomain8616) -> bool:
        """Recompute the target and require the original caller evidence."""
        return scope is self.scope and prove_scoped_near_memory_target_8616(scope) == self


def prove_scoped_near_memory_target_8616(
    scope: Real16InvocationDomain8616,
) -> ScopedNearMemoryTarget8616 | ScopedNearMemoryTargetFailure8616:
    """Replay the memory CALL without reading its operand after the return push."""
    from inertia.ir.real16_invocation_domain import Real16InvocationDomain8616

    if type(scope) is not Real16InvocationDomain8616:
        return ScopedNearMemoryTargetFailure8616.INVOCATION
    try:
        # The external loader may have no mapping for an incomplete native operand.
        project = cast("Project", scope.project)
        operand = read_near_memory_call_8616(project.loader.memory.load, scope.callsite_addr)
    except (AttributeError, KeyError):
        return ScopedNearMemoryTargetFailure8616.NATIVE_BYTES
    if operand is None:
        return ScopedNearMemoryTargetFailure8616.MEMORY_FORM
    if not scope.complete or scope.callsite_memory is None:
        return ScopedNearMemoryTargetFailure8616.INVOCATION
    # The authenticated transfer consumed the LOAD before any return slot
    # overwrite. An unknown LOAD kills IP, including a previous CALL's value.
    state = dict(scope.callsite_call_state)
    selector, offset = state.get("cs"), state.get("ip")
    if not (type(selector) is int and 0 <= selector <= 0xFFFF
            and type(offset) is int and 0 <= offset <= 0xFFFF):
        return ScopedNearMemoryTargetFailure8616.CONTROL_STATE
    return ScopedNearMemoryTarget8616(
        scope, scope.callsite_addr, operand, selector, offset,
        concrete_loader_control_address(selector, offset, ControlWidth.WORD),
    )
