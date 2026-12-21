"""A conditional step's callee evidence through the entry pipeline and solver.

Layer: tests.
Responsibility: a CALL's callee is discharged in the caller's solved state,
whether it is a byte-proven helper or a closure proven through its own
near-call scope bound to that CALL.
"""
from typing import cast

import pytest

from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    DirectCallTargetResolver8616,
)
from inertia.ir.entry_domain_call_preservation import (
    Real16InvocationSource8616,
    install_real16_invocation_source_8616,
)
from inertia.ir.near_call_entry_pipeline import (
    NearCallEntryPipelineFailure8616,
    NearCallEntryPipelineStatus8616,
    prepare_near_call_entry_pipeline_8616,
)
from inertia.ir.near_call_jump_scope import near_call_scope_selector_domain_8616
from inertia.ir.near_call_preservation import (
    ConditionalCalleeSelectorDomain8616,
    ConditionalNearCallPreservationFailure8616,
    ScopedCalleeEvidence8616,
)
from inertia.ir.segment_state import build_x86_16_segment_state_artifact
from inertia.ir.segment_state_transfer import architectural_live_in_state
from tests.ir.test_near_call_preservation import (
    _BASE,
    _INCOMING,
    _INCOMING_HIGH,
    _probe_surface,
    _surface,
)

pytestmark = pytest.mark.decompiler

_FORWARD_CALLER = 0x8800
_FORWARD_CALLEE = 0x9000
_FORWARD_LEAF = 0x10008


def _laid_out(*pieces: tuple[int, str]) -> bytes:
    """Lay out code pieces at absolute addresses over NOP filler."""
    end = max(address + len(bytes.fromhex(code)) for address, code in pieces)
    image = bytearray(b"\x90" * (end - _BASE))
    for address, code in pieces:
        image[address - _BASE:address - _BASE + len(bytes.fromhex(code))] = bytes.fromhex(code)
    return bytes(image)


_FORWARD_CALLEE_CODE = _laid_out(
    (_INCOMING, "e8fd77"),  # 0x1000: incoming near CALL -> caller 0x8800
    (_FORWARD_CALLER, "e8fd07c3"),  # CALL -> callee 0x9000; RET
    (_FORWARD_CALLEE, "e80570c3"),  # CALL -> leaf 0x10008, past what CS 0 fetches; RET
    (_FORWARD_LEAF, "c3"),
)
_CS_POPPING_CALLEE_CODE = _laid_out(
    (_INCOMING, "e8fd77"),  # 0x1000: incoming near CALL -> caller 0x8800
    (_FORWARD_CALLER, "e8fd07c3"),  # CALL -> callee 0x9000; RET
    (_FORWARD_CALLEE, "e80570cb"),  # CALL -> leaf 0x10008; RETF pops CS
    (_FORWARD_LEAF, "c3"),
)


def _forward_callee_surface(code: bytes = _FORWARD_CALLEE_CODE):
    """The caller's only CALL enters a closure whose own CALL goes forward."""
    return _surface(
        code, incoming=_INCOMING, root=_FORWARD_CALLER, root_end=_FORWARD_CALLER + 4,
        outgoing=_FORWARD_CALLER, next_addr=_FORWARD_CALLER + 3, target=_FORWARD_CALLEE,
    )


def _entry(surface):
    """Prepare the caller's conditional entry through its installed incoming CALL."""
    install_real16_invocation_source_8616(
        surface.project,
        Real16InvocationSource8616(object(), None, surface.context.callsite_index),
    )
    return prepare_near_call_entry_pipeline_8616(surface.project, surface.boundary)


def _solved_state(entry):
    """Solve the caller's segment state under its conditional entry."""
    return build_x86_16_segment_state_artifact(
        entry.bundle.artifact, near_call_scope=entry.scope, scoped_view=entry.view,
    )


def test_probe_call_is_discharged_in_the_solved_state() -> None:
    """A CALL to the byte-proven probe keeps CS in the state solved under the scope."""
    surface = _probe_surface()
    result = _entry(surface)
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    state = _solved_state(result.entry)
    assert state.near_call_scope is result.entry.scope
    assert state.summary["classified_call_count"] == 1
    assert state.state_after_instruction(0x1020, "cs") == architectural_live_in_state("cs")


def test_closure_callee_is_proven_through_its_own_scope() -> None:
    """A callee whose forward CALL only a caller entry can prove closes through its own scope."""
    surface = _forward_callee_surface()
    result = _entry(surface)
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    entry = result.entry
    (step,) = entry.scope.preservations
    scoped = step.callee
    assert type(scoped) is ScopedCalleeEvidence8616
    # The callee's entry is bound to this exact CALL, from the caller's census.
    assert scoped.caller_call.callsite_addr == _FORWARD_CALLER
    assert scoped.coverage.artifact.function_addr == _FORWARD_CALLEE
    assert scoped.authenticates(surface.project)
    assert scoped.state.scoped_view is scoped.pipeline.view
    assert scoped.state.near_call_scope is scoped.pipeline.scope
    # CS 0 lands on the caller but the callee's forward CALL then escapes:
    # the step holds only where the callee's whole scope holds.
    assert (step.callee_domain.selector_low, step.callee_domain.selector_high) == (
        1, _INCOMING_HIGH,
    )
    assert near_call_scope_selector_domain_8616(entry.scope) == step.callee_domain
    state = _solved_state(entry)
    assert state.summary["classified_call_count"] == 1
    assert state.state_after_instruction(_FORWARD_CALLER, "cs") == architectural_live_in_state("cs")
    # The caller's seal re-reads the callee's bytes through the nested scope.
    surface.project.loader.memory.store(_FORWARD_CALLEE + 1, b"\x06")
    assert not entry.authenticates(surface.project)


def test_callee_scope_must_preserve_cs() -> None:
    """A callee returning with CS popped is no preserved callee under any selector."""
    surface = _forward_callee_surface(_CS_POPPING_CALLEE_CODE)
    result = _entry(surface)
    assert result.status is NearCallEntryPipelineStatus8616.REFUSED
    assert result.preservation_failure is ConditionalNearCallPreservationFailure8616.CS_NOT_PRESERVED
    assert result.preservation_refusal is not None
    assert result.preservation_refusal.callsite_addr == _FORWARD_CALLER


def _consume(surface, step) -> bool:
    """Revalidate one retained step through the standalone consumer."""
    from inertia.ir.near_call_preservation import consume_conditional_near_call_preservation_8616
    from tests.ir.test_near_call_preservation import _resolver

    return consume_conditional_near_call_preservation_8616(
        surface.project, step, artifact=step.theorem.artifact, context=step.theorem.context,
        block=step.theorem.block, instruction=step.theorem.instruction,
        direct_target_resolver=cast(DirectCallTargetResolver8616, _resolver(surface.project)),
    )


def test_consumer_refuses_a_dropped_or_widened_callee_scope() -> None:
    """The retained step is the one proven: its callee scope and its exact domain."""
    from dataclasses import replace

    surface = _forward_callee_surface()
    result = _entry(surface)
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    (step,) = result.entry.scope.preservations
    assert _consume(surface, step)
    # The universal closure alone owes the nested CALL the scope discharged.
    assert not _consume(surface, replace(step, callee=step.callee.closure))
    # CS 0 enters the caller but not the callee's whole scope.
    assert not _consume(surface, replace(
        step, callee_domain=ConditionalCalleeSelectorDomain8616(0, _INCOMING_HIGH),
    ))


_SECOND_CALLEE = 0x9800
_CHAINED_CALLEE_CODE = _laid_out(
    (_INCOMING, "e8fd77"),  # 0x1000: incoming near CALL -> caller 0x8800
    (_FORWARD_CALLER, "e8fd07c3"),  # CALL -> callee 0x9000; RET
    (_FORWARD_CALLEE, "e8fd07c3"),  # CALL -> second callee 0x9800; RET
    (_SECOND_CALLEE, "e80568c3"),  # CALL -> leaf 0x10008; RET
    (_FORWARD_LEAF, "c3"),
)


def test_each_callee_on_the_chain_is_proven_through_its_own_scope() -> None:
    """A callee whose own callee also calls forward recurses through the same path."""
    surface = _forward_callee_surface(_CHAINED_CALLEE_CODE)
    result = _entry(surface)
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    (step,) = result.entry.scope.preservations
    scoped = step.callee
    assert type(scoped) is ScopedCalleeEvidence8616
    (nested,) = scoped.pipeline.scope.preservations
    assert type(nested.callee) is ScopedCalleeEvidence8616
    assert nested.callee.coverage.artifact.function_addr == _SECOND_CALLEE
    assert nested.callee.caller_call.callsite_addr == _FORWARD_CALLEE
    assert (nested.callee_domain.selector_low, nested.callee_domain.selector_high) == (1, 0x880)
    # Both scopes exclude CS 0, so the caller's step does too.
    assert (step.callee_domain.selector_low, step.callee_domain.selector_high) == (
        1, _INCOMING_HIGH,
    )
    state = _solved_state(result.entry)
    assert state.summary["classified_call_count"] == 1


def test_a_callee_that_calls_back_into_its_caller_refuses() -> None:
    """A cycle is refused where it closes, without proving either side through the other."""
    code = _laid_out(
        (_INCOMING, "e8fd77"),  # 0x1000: incoming near CALL -> caller 0x8800
        (_FORWARD_CALLER, "e8fd07c3"),  # CALL -> callee 0x9000; RET
        (_FORWARD_CALLEE, "e8fbf7c3"),  # CALL -> back into the caller 0x8800; RET
    )
    surface = _forward_callee_surface(code)
    result = _entry(surface)
    assert result.status is NearCallEntryPipelineStatus8616.REFUSED, result.to_dict()
    assert result.entry is None


def test_refusal_keeps_the_callees_own_first_cause() -> None:
    """When the callee's own CALL refuses, the caller's refusal names that CALL."""
    code = _laid_out(
        (_INCOMING, "e8fd77"),  # 0x1000: incoming near CALL -> caller 0x8800
        (_FORWARD_CALLER, "e8fd07c3"),  # CALL -> callee 0x9000; RET
        (_FORWARD_CALLEE, "e80570c3"),  # CALL -> leaf 0x10008; RET
        (_FORWARD_LEAF, "cb"),  # RETF: the leaf returns with CS popped
    )
    surface = _forward_callee_surface(code)
    result = _entry(surface)
    assert result.status is NearCallEntryPipelineStatus8616.REFUSED
    assert result.preservation_failure is ConditionalNearCallPreservationFailure8616.DEPENDENCY_UNPROVEN
    refusal = result.preservation_refusal
    assert refusal is not None
    assert refusal.callsite_addr == _FORWARD_CALLER
    nested = refusal.callee_entry_refusal
    assert nested is not None
    assert nested.preservation_failure is ConditionalNearCallPreservationFailure8616.CS_NOT_PRESERVED
    assert nested.preservation_refusal is not None
    assert nested.preservation_refusal.callsite_addr == _FORWARD_CALLEE
    report = result.to_dict()
    assert report["preservation_refusal"]["callee_entry_refusal"]["preservation_refusal"][
        "callsite_addr"
    ] == _FORWARD_CALLEE


_LOOPING_CALLEE = 0x1020
_LOOPING_CALLEE_CODE = (
    bytes.fromhex(
        "e80d00"          # 0x1000: incoming near CALL -> caller 0x1010
        "9090909090"      # 0x1003: filler
        "c3"              # 0x1008: leaf RET
        "90909090909090"  # 0x1009: filler
        "e80d00c3"        # 0x1010: caller CALL -> callee 0x1020; RET
    )
    + b"\x90" * 12       # 0x1014: filler
    + bytes.fromhex(
        "e8e5ff"          # 0x1020: callee CALL -> leaf 0x1008
        "48"              # 0x1023: dec ax
        "75fa"            # 0x1024: jnz 0x1020, back over the CALL
        "c3"              # 0x1026: RET
    )
)


def test_callee_without_a_universal_closure_is_proven_through_its_own_scope() -> None:
    """A callee the universal route cannot close is proven by its own scope bound to the CALL."""
    surface = _surface(
        _LOOPING_CALLEE_CODE, root=0x1010, root_end=0x1014,
        outgoing=0x1010, next_addr=0x1013, target=_LOOPING_CALLEE,
    )
    result = _entry(surface)
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    (step,) = result.entry.scope.preservations
    assert type(step.callee) is ScopedCalleeEvidence8616
    assert step.callee.coverage.artifact.function_addr == _LOOPING_CALLEE
    assert step.callee.caller_call.callsite_addr == 0x1010
    assert step.callee.authenticates(surface.project)
    assert _consume(surface, step)
    state = _solved_state(result.entry)
    assert state.summary["classified_call_count"] == 1
    assert state.state_after_instruction(0x1010, "cs") == architectural_live_in_state("cs")


_FORWARD_JUMP_CALLER = 0x9000
_FORWARD_JUMP_CALLEE = 0x10008
_FORWARD_JUMP_CALLEE_CODE = _laid_out(
    (_INCOMING, "e8fd7f"),  # 0x1000: incoming near CALL -> caller 0x9000
    (_FORWARD_JUMP_CALLER, "e80570c3"),  # CALL -> callee 0x10008; RET
    (_FORWARD_JUMP_CALLER + 4, "c3"),  # 0x9004: leaf RET
    (_FORWARD_JUMP_CALLEE, "e8f98f"),  # CALL -> leaf 0x9004
    (_FORWARD_JUMP_CALLEE + 3, "e90d00"),  # jmp 0x1001B: wraps under the lowest entry selector
    (_FORWARD_JUMP_CALLEE + 0x13, "c3"),  # 0x1001B: RET
)


def _forward_jump_surface(code: bytes = _FORWARD_JUMP_CALLEE_CODE):
    """The caller's only CALL enters a closure whose own jump goes forward."""
    return _surface(
        code, incoming=_INCOMING, root=_FORWARD_JUMP_CALLER,
        root_end=_FORWARD_JUMP_CALLER + 4, outgoing=_FORWARD_JUMP_CALLER,
        next_addr=_FORWARD_JUMP_CALLER + 3, target=_FORWARD_JUMP_CALLEE,
    )


def test_a_scoped_transfer_holds_across_the_scopes_selector_domain() -> None:
    """A jump that wraps only for selectors outside the scope's domain is admitted."""
    surface = _forward_jump_surface()
    result = _entry(surface)
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    (step,) = result.entry.scope.preservations
    scoped = step.callee
    assert type(scoped) is ScopedCalleeEvidence8616
    # jmp 0x1000b -> 0x1001b. Selector 1 fetches the jump but wraps its
    # target; the body ending at 0x1001b already keeps selector 1 out of the
    # callee's scope, so the jump holds for every selector the scope proves.
    (jump,) = scoped.pipeline.view.proof.admitted
    assert (jump.head, jump.target) == (_FORWARD_JUMP_CALLEE + 3, 0x1001B)
    domain = near_call_scope_selector_domain_8616(scoped.pipeline.scope)
    assert domain is not None and domain.selector_low == 2
    assert scoped.selector_domain == domain
    # The caller's step holds where its own entry's domain meets the
    # callee's: its incoming CALL admits selectors up to 0x100.
    assert step.callee_domain == ConditionalCalleeSelectorDomain8616(2, 0x100)
    assert near_call_scope_selector_domain_8616(result.entry.scope) == step.callee_domain
    assert scoped.authenticates(surface.project)
    assert _consume(surface, step)
    state = _solved_state(result.entry)
    assert state.summary["classified_call_count"] == 1
    # A changed displacement no longer reaches the recorded target.
    surface.project.loader.memory.store(_FORWARD_JUMP_CALLEE + 4, b"\x0c")
    assert not scoped.authenticates(surface.project)


_NO_SELECTOR_CALLER = 0x8808
_NO_SELECTOR_CALLEE = 0x10808
_NO_SELECTOR_CALLEE_CODE = _laid_out(
    (_INCOMING, "e80578"),  # 0x1000: incoming near CALL -> caller 0x8808
    (_NO_SELECTOR_CALLER, "e8fd7fc3"),  # CALL -> callee 0x10808; RET
    (_NO_SELECTOR_CALLEE, "e9f27f"),  # jmp -> 0x18800: the body outruns every entry selector
    (0x18800, "c3"),
)


def test_a_scope_that_proves_no_selector_refuses_by_name() -> None:
    """A body no selector fetches whole leaves the scoped proof no premise."""
    surface = _surface(
        _NO_SELECTOR_CALLEE_CODE, incoming=_INCOMING, root=_NO_SELECTOR_CALLER,
        root_end=_NO_SELECTOR_CALLER + 4, outgoing=_NO_SELECTOR_CALLER,
        next_addr=_NO_SELECTOR_CALLER + 3, target=_NO_SELECTOR_CALLEE,
    )
    result = _entry(surface)
    assert result.status is NearCallEntryPipelineStatus8616.REFUSED
    assert result.entry is None
    refusal = result.preservation_refusal
    assert refusal is not None
    assert refusal.callsite_addr == _NO_SELECTOR_CALLER
    nested = refusal.callee_entry_refusal
    assert nested is not None
    assert nested.refused_function_addr == _NO_SELECTOR_CALLEE
    assert nested.failure is NearCallEntryPipelineFailure8616.VIEW_UNPROVED
    assert nested.detail is not None
    assert "entry_jump_domain_scope_domain_empty" in nested.detail


_NO_CALL_CALLEE_CODE = _laid_out(
    (_INCOMING, "e8fd7f"),  # 0x1000: incoming near CALL -> caller 0x9000
    (_FORWARD_JUMP_CALLER, "e80570c3"),  # CALL -> callee 0x10008; RET
    (_FORWARD_JUMP_CALLEE, "e90d00"),  # jmp -> 0x10018
    (_FORWARD_JUMP_CALLEE + 0x10, "c3"),  # 0x10018: RET
)


def test_a_callee_without_calls_is_proven_through_its_own_scope() -> None:
    """An empty CALL census is a complete one: the scope carries the pending jumps."""
    surface = _forward_jump_surface(_NO_CALL_CALLEE_CODE)
    result = _entry(surface)
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    (step,) = result.entry.scope.preservations
    scoped = step.callee
    assert type(scoped) is ScopedCalleeEvidence8616
    assert scoped.pipeline.scope.preservations == ()
    (jump,) = scoped.pipeline.view.proof.admitted
    assert (jump.head, jump.target) == (_FORWARD_JUMP_CALLEE, _FORWARD_JUMP_CALLEE + 0x10)
    assert scoped.selector_domain == ConditionalCalleeSelectorDomain8616(2, 0x900)
    assert step.callee_domain == ConditionalCalleeSelectorDomain8616(2, 0x100)
    assert scoped.authenticates(surface.project)
    assert _consume(surface, step)
    state = _solved_state(result.entry)
    assert state.summary["classified_call_count"] == 1


def test_the_callee_seal_never_replays_a_diagnostic_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A scope's dependency seal reads retained facts; it does not revalidate a view."""
    from inertia.ir.near_call_jump_scope import _dependency_facts_8616
    from inertia.ir.scoped_function_ir_view import ScopedFunctionIRView8616

    surface = _forward_callee_surface()
    result = _entry(surface)
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    (step,) = result.entry.scope.preservations
    reports: list[object] = []
    original = ScopedFunctionIRView8616.to_dict
    monkeypatch.setattr(
        ScopedFunctionIRView8616, "to_dict",
        lambda view: (reports.append(view), original(view))[1],
    )
    before = _dependency_facts_8616(result.entry.scope)
    assert reports == []
    assert _dependency_facts_8616(result.entry.scope) == before
    # A nested step's retained content is still part of the seal.
    (nested,) = step.callee.pipeline.scope.preservations
    object.__setattr__(nested, "callee_domain", ConditionalCalleeSelectorDomain8616(0, 1))
    assert _dependency_facts_8616(result.entry.scope) != before


def test_an_elapsed_census_deadline_is_not_reported_as_a_spent_budget() -> None:
    """Time running out is typed apart from work running out."""
    import time

    import inertia.ir.ir_boundary_cfg as cov_mod
    from inertia.ir.segment_call_preservation import (
        segment_call_dependency_traversal_scope_8616,
    )

    F = cov_mod.IRBoundaryCoverageFailure8616
    surface = _forward_callee_surface()
    with segment_call_dependency_traversal_scope_8616() as traversal:
        traversal.census_deadline = time.monotonic() - 1.0
        assert cov_mod._universal_native_census_failure_8616(surface.boundary) is (
            F.CENSUS_DEADLINE_EXCEEDED
        )
    # With time left the same census is decided on its bytes, never on the clock.
    with segment_call_dependency_traversal_scope_8616() as traversal:
        verdict = cov_mod._universal_native_census_failure_8616(surface.boundary)
    assert verdict in (None, F.NATIVE_CENSUS_MISMATCH)
    # A closure refused on the deadline names it beside its typed failure.
    from inertia.ir.segment_effect_closure import (
        SegmentEffectClosureFailure8616,
        closure_failure_detail_8616,
        prove_segment_effect_closure_8616,
    )

    result = _entry(surface)
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    (step,) = result.entry.scope.preservations
    scoped = step.callee
    assert closure_failure_detail_8616(scoped.closure) is None
    with segment_call_dependency_traversal_scope_8616() as traversal:
        traversal.census_deadline = time.monotonic() - 1.0
        refused = prove_segment_effect_closure_8616(scoped.closure.coverage, scoped.state)
        assert refused.failure is SegmentEffectClosureFailure8616.COVERAGE_INCOMPLETE
        assert closure_failure_detail_8616(refused) == (
            "coverage_incomplete: census_deadline_exceeded"
        )
