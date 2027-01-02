"""A private semantic projection retains its native conditional entry."""

from dataclasses import replace

import pytest

from inertia.ir.declared_entry_pipeline import (
    prepare_declared_entry_pipeline_8616,
    retain_declared_entry_pipeline_8616,
)
from inertia.ir.entry_projection_mode import (
    EntryProjectionMode8616,
    entry_projection_mode_for_scope_8616,
)
from inertia.ir.scoped_function_ir_view import ScopedFunctionIRView8616
from inertia.ir.segment_state import build_x86_16_segment_state_artifact
from inertia.semantics.call_stack_effect_pipeline import (
    CallSemanticProjection8616,
    _publish_semantic_artifacts_8616,
    build_semantic_function_ssa_8616,
)
from inertia.semantics.scoped_call_projection import (
    ScopedCallSemanticInput8616,
    scoped_call_blocks_8616,
    scoped_call_semantic_input_8616,
)
from inertia.validation.declared_entry_premise import (
    EntryPremiseStatus8616,
    collect_entry_premise_8616,
)
from tests.validation.test_near_call_entry_premise import _attached

pytestmark = pytest.mark.decompiler


def test_native_near_call_semantic_projection_stays_conditional() -> None:
    """Owned semantic transforms may consume the same exact native scope."""
    project, codegen = _attached()
    state = codegen._inertia_segment_state_artifact
    scope, view = state.near_call_scope, state.scoped_view
    projected = view.cfg_projection_for(scope, mode=EntryProjectionMode8616.CALL_TARGETS)
    assert projected is not None
    source = state.source_artifact
    semantic_input = ScopedCallSemanticInput8616(
        project, view.boundary, source,
        replace(source, blocks=scoped_call_blocks_8616(projected), refusals=()), scope, view,
    )
    effects, outputs, ssa = build_semantic_function_ssa_8616(
        project, view.boundary, ir_artifact=semantic_input.input_ir,
    )
    projection = CallSemanticProjection8616(source, effects, outputs, ssa, semantic_input)
    assert projection.complete
    codegen._inertia_vex_ir_artifact = outputs.function
    codegen._inertia_vex_ir_function_ssa = ssa
    codegen._inertia_call_semantic_projection_8616 = projection
    receipt = collect_entry_premise_8616(project, codegen)
    assert receipt is not None
    assert receipt.status is EntryPremiseStatus8616.CONDITIONAL
    # Equal serialized coordinates cannot replace the authenticated scope.
    codegen._inertia_call_semantic_projection_8616 = replace(
        projection, scoped_input=replace(semantic_input, scope=replace(scope)),
    )
    refused = collect_entry_premise_8616(project, codegen)
    assert refused is not None
    assert refused.status is EntryPremiseStatus8616.REFUSED


def _declared_projection() -> tuple[object, object, object, object]:
    """Build a declared control-only entry whose call-Semantics projection is complete."""
    import inertia.ir.entry_domain_call_preservation as call_owner
    from tests.lowering.test_scoped_call_stack_inputs import _codegen_for
    from tests.support.scoped_stack_fixture import (
        CALLEE_LOOP,
        CALLER,
        CALLSITE,
        build_scoped_stack_parts_8616,
    )

    parts = build_scoped_stack_parts_8616(4, CALLEE_LOOP, two_calls=False)
    project = parts['project']
    codegen = _codegen_for(project, CALLER, (CALLSITE,))
    call_owner.install_real16_invocation_source_8616(
        project,
        call_owner.Real16InvocationSource8616(
            boot=parts['boot'], boot_recompute=parts['recompute'],
            callsite_index=parts['index'], function_entries=(parts['admission'],),
        ),
    )
    entry = prepare_declared_entry_pipeline_8616(project, codegen, CALLER)
    retain_declared_entry_pipeline_8616(codegen, entry)
    source = entry.bundle.artifact
    scoped = scoped_call_semantic_input_8616(
        project, codegen, project.kb.functions.function(addr=CALLER, create=True), source,
    )
    assert scoped is not None
    effects, outputs, ssa = build_semantic_function_ssa_8616(
        project, scoped.function, ir_artifact=scoped.input_ir,
    )
    _publish_semantic_artifacts_8616(
        project, codegen, source, effects, outputs, ssa, scoped_input=scoped,
    )
    codegen._inertia_segment_state_artifact = build_x86_16_segment_state_artifact(
        source, invocation_scope=entry.scope, scoped_view=entry.view,
    )
    return project, codegen, entry, codegen._inertia_call_semantic_projection_8616


def test_declared_projection_premise_authenticates_the_view_once_per_collect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A complete projection consumed its view in this call; the collect does not replay it again."""
    project, codegen, entry, projection = _declared_projection()
    assert entry_projection_mode_for_scope_8616(entry.scope) is EntryProjectionMode8616.CONTROL_ONLY
    assert projection.complete
    replays: list[object] = []
    real = ScopedFunctionIRView8616._validated_application_for

    def counted(self: object, *args: object) -> object:
        replays.append(self)
        return real(self, *args)

    monkeypatch.setattr(ScopedFunctionIRView8616, '_validated_application_for', counted)
    receipt = collect_entry_premise_8616(project, codegen)
    assert receipt is not None and receipt.status is EntryPremiseStatus8616.CONDITIONAL
    # One authentication of the scoped view: the projection's own.
    assert len(replays) == 1 and replays[0] is entry.view
    # A binding without a scoped input is refused before any replay.
    state = codegen._inertia_segment_state_artifact
    codegen._inertia_call_semantic_projection_8616 = replace(projection, scoped_input=None)
    replays.clear()
    assert collect_entry_premise_8616(project, codegen).status is EntryPremiseStatus8616.REFUSED
    assert replays == []
    # Raw input has no projection: the collect authenticates the view itself.
    codegen._inertia_vex_ir_artifact = state.source_artifact
    codegen._inertia_call_semantic_projection_8616 = None
    replays.clear()
    assert collect_entry_premise_8616(project, codegen).status is EntryPremiseStatus8616.CONDITIONAL
    assert len(replays) == 1 and replays[0] is entry.view
    # Changed native bytes are refused by the next collect's own authentication.
    codegen._inertia_vex_ir_artifact = projection.outputs.function
    codegen._inertia_vex_ir_function_ssa = projection.function_ssa
    codegen._inertia_call_semantic_projection_8616 = projection
    assert collect_entry_premise_8616(project, codegen).status is EntryPremiseStatus8616.CONDITIONAL
    project.loader.memory.store(entry.bundle.artifact.function_addr, b'\x90')
    replays.clear()
    assert collect_entry_premise_8616(project, codegen).status is EntryPremiseStatus8616.REFUSED
    assert replays and all(view is entry.view for view in replays)


def test_guarded_boot_entry_premise_tracks_live_prefix(monkeypatch):
    """A checked boot CALL stays conditional and replays its source and dispatch dependencies."""

    from inertia.ir.guarded_boot_view import guarded_boot_worker_8616
    from inertia.ir.native_import_surface_cache import native_import_request_8616
    from inertia.validation.declared_entry_premise import (
        entry_premise_cache_identity_8616,
        valid_entry_premise_projection_8616,
    )
    from inertia.validation.tail_validation import (
        collect_x86_16_tail_validation_summary,
        compare_x86_16_tail_validation_summaries,
        x86_16_tail_validation_result_passed,
    )
    from tests.ir.test_declared_entry_pipeline_attach import _run_full_prefix
    from tests.ir.test_raw_boot_call_prefix import PREFIX_CALLEE, _guarded_return_world
    from tests.lowering.test_scoped_call_stack_inputs import _caller_codegen

    project, _, _, _ = _guarded_return_world(monkeypatch, with_arguments=True)
    project.kb.functions.function(addr=PREFIX_CALLEE, create=True)
    codegen = _caller_codegen(project, PREFIX_CALLEE)
    with native_import_request_8616(), guarded_boot_worker_8616(project):
        _run_full_prefix(project, codegen)
        entry = codegen._inertia_declared_entry_pipeline_8616
        state = codegen._inertia_segment_state_artifact
        receipt = collect_entry_premise_8616(project, codegen)
        assert receipt.status is EntryPremiseStatus8616.CONDITIONAL
        data = receipt.to_dict()
        assert valid_entry_premise_projection_8616(data)
        assert data["payload"]["authority"] == "guarded_boot_call"
        summary = collect_x86_16_tail_validation_summary(project, codegen)
        compared = compare_x86_16_tail_validation_summaries(summary, summary)
        assert compared["status"] == EntryPremiseStatus8616.CONDITIONAL
        assert not x86_16_tail_validation_result_passed(compared)
        assert "declaration" not in data["payload"]
        assert len(data["payload"]["guarded_returns"]) == 3
        data["payload"]["guarded_returns"].clear()
        assert not valid_entry_premise_projection_8616(data)
        assert collect_entry_premise_8616(project, codegen) == receipt
        key = entry_premise_cache_identity_8616(codegen)
        with monkeypatch.context() as other:
            other.delattr(codegen, "_inertia_segment_state_artifact")
            assert collect_entry_premise_8616(project, codegen).status is EntryPremiseStatus8616.REFUSED
        with monkeypatch.context() as other:
            other.setattr(codegen, "_inertia_segment_state_artifact", replace(state, invocation_scope=None, scoped_view=None))
            assert collect_entry_premise_8616(project, codegen).status is EntryPremiseStatus8616.REFUSED
        with monkeypatch.context() as other:
            other.delattr(codegen, "_inertia_declared_entry_pipeline_8616")
            assert entry_premise_cache_identity_8616(codegen) != key
            assert collect_entry_premise_8616(project, codegen).status is EntryPremiseStatus8616.REFUSED
        with monkeypatch.context() as other:
            other.setattr(project, "_inertia_real16_invocation_source_8616", replace(entry.source))
            assert collect_entry_premise_8616(project, codegen).status is EntryPremiseStatus8616.REFUSED
        with monkeypatch.context() as other:
            other.setattr(codegen, "_inertia_vex_ir_artifact", replace(codegen._inertia_vex_ir_artifact))
            assert collect_entry_premise_8616(project, codegen).status is EntryPremiseStatus8616.REFUSED
        project.loader.memory.store(0x1098, b"\xf4")
        assert collect_entry_premise_8616(project, codegen).status is EntryPremiseStatus8616.REFUSED
