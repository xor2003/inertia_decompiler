"""Native indexed entry production; no whole-function validation claim."""
from dataclasses import replace
from types import SimpleNamespace

import capstone
import pytest

from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    DecodedDirectCallsite8616,
    DecodedDirectCallsiteIndex8616,
    DecodedDirectCallsiteIndexStats8616,
)
from inertia.ir.entry_domain_call_preservation import (
    Real16InvocationSource8616,
    install_real16_invocation_source_8616,
)
from inertia.ir.near_call_entry_pipeline import (
    NativeNearCallPipeline8616,
    NearCallEntryPipelineFailure8616,
    NearCallEntryPipelineStatus8616,
    prepare_near_call_entry_pipeline_8616,
)
from inertia.ir.vex_import import raw_x86_16_import_bundle_for_artifact_8616
from inertia.pipeline.errors import PipelineHardError
from tests.ir.test_declared_entry_pipeline_attach import _run_full_prefix
from tests.ir.test_near_call_preservation import _CODE, _ROOT, _decode, _surface
from tests.ir.test_near_call_scoped_view import _native_pending_view_surface

pytestmark = pytest.mark.decompiler


def _installed():
    surface, _ = _native_pending_view_surface()
    # Boot is inventory provenance only: this producer grants no boot theorem.
    source = Real16InvocationSource8616(object(), None, surface.context.callsite_index)
    install_real16_invocation_source_8616(surface.project, source)
    return surface, source


@pytest.mark.parametrize("reuse_raw", [False, True])
def test_indexed_native_calls_build_conditional_private_entry(reuse_raw):
    surface, source = _installed()
    bundle = (raw_x86_16_import_bundle_for_artifact_8616(
        surface.project, surface.boundary, surface.artifact,
    ) if reuse_raw else None)
    result = prepare_near_call_entry_pipeline_8616(surface.project, surface.boundary, bundle=bundle)
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    assert result.entry is not None
    entry = result.entry
    assert entry.source is source
    if reuse_raw:
        assert entry.bundle.artifact is surface.artifact
    assert entry.bundle.artifact is entry.scope.artifact
    assert entry.view.source_artifact is entry.bundle.artifact
    assert entry.view.near_call_scope is entry.scope
    assert not entry.view.complete
    assert entry.view.complete_for(entry.scope)
    assert result.stats.materialized_count == 1
    assert result.stats.failure_count == 0
    assert entry.authenticates(surface.project)
    install_real16_invocation_source_8616(surface.project, None)
    assert not entry.authenticates(surface.project)


@pytest.mark.parametrize("corruption", ["missing", "ambiguous", "native_bytes"])
def test_indexed_entry_refuses_missing_ambiguous_or_stale_source(corruption):
    surface, source = _installed()
    if corruption == "missing":
        install_real16_invocation_source_8616(surface.project, None)
    elif corruption == "ambiguous":
        index = source.callsite_index
        rows = index.for_target(surface.boundary.addr)
        changed = replace(index, _entries_by_normalized_target={surface.boundary.addr: rows * 2})
        install_real16_invocation_source_8616(surface.project, replace(source, callsite_index=changed))
    else:
        surface.project.loader.memory.store(surface.context.callsite_addr + 1, b"\x00")
    result = prepare_near_call_entry_pipeline_8616(surface.project, surface.boundary)
    assert result.status is NearCallEntryPipelineStatus8616.REFUSED
    assert result.entry is None
    assert result.failure is not None
    assert result.stats.materialized_count == 0
    assert result.stats.failure_count == 1


def _semantics_attached_native():
    """Attach conditional call Semantics to a native entry through the prefix."""
    surface, source = _installed()
    project, address = surface.project, surface.boundary.addr
    project.kb.functions.function(addr=address, create=True)
    codegen = SimpleNamespace(cfunc=SimpleNamespace(addr=address))
    _run_full_prefix(project, codegen)
    entry = codegen._inertia_declared_entry_pipeline_8616
    assert type(entry) is NativeNearCallPipeline8616
    projection = codegen._inertia_call_semantic_projection_8616
    assert projection.scoped_input is not None
    assert projection.scoped_input.scope is entry.scope
    assert projection.scoped_input.view is entry.view
    return surface, source, codegen, entry, projection


def test_repeat_skips_constructor_but_authenticates_outputs_for_native(monkeypatch):
    """An unchanged native second pass reuses only after output authentication."""
    from inertia.semantics import call_stack_effect_pipeline as owner
    from inertia.semantics.scoped_call_projection import ScopedCallSemanticInput8616

    surface, _source, codegen, _entry, _projection = _semantics_attached_native()
    counts = {"constructor": 0, "outputs": 0}
    construct = owner.scoped_call_semantic_input_8616
    authenticate = ScopedCallSemanticInput8616.authenticates_outputs

    def counted_constructor(*args):
        counts["constructor"] += 1
        return construct(*args)

    def counted_outputs(*args):
        counts["outputs"] += 1
        return authenticate(*args)

    monkeypatch.setattr(owner, "scoped_call_semantic_input_8616", counted_constructor)
    monkeypatch.setattr(ScopedCallSemanticInput8616, "authenticates_outputs", counted_outputs)
    assert owner.apply_x86_16_call_stack_effects_8616(surface.project, codegen) is False
    assert counts == {"constructor": 0, "outputs": 1}
    surface.project.loader.memory.store(surface.boundary.addr + 1, b"\x00")
    with pytest.raises(PipelineHardError):
        owner.apply_x86_16_call_stack_effects_8616(surface.project, codegen)
    assert counts == {"constructor": 0, "outputs": 2}


@pytest.mark.parametrize(
    "mutation",
    ["revoked", "project", "function", "source", "view", "scope", "bundle", "universal"],
)
def test_native_changed_context_cannot_reuse_scoped_projection(monkeypatch, mutation):
    """Changed native context must rebuild rather than consume the old proof."""
    from inertia.semantics import call_stack_effect_pipeline as owner

    surface, _source, codegen, entry, projection = _semantics_attached_native()
    scoped = projection.scoped_input
    if mutation == "revoked":
        del codegen._inertia_declared_entry_pipeline_8616
    elif mutation == "project":
        projection = replace(projection, scoped_input=replace(scoped, project=object()))
    elif mutation == "function":
        projection = replace(projection, scoped_input=replace(scoped, function=object()))
    elif mutation == "source":
        projection = replace(
            projection, scoped_input=replace(scoped, source_ir=replace(scoped.source_ir)))
    elif mutation == "view":
        codegen._inertia_declared_entry_pipeline_8616 = replace(entry, view=replace(entry.view))
    elif mutation == "scope":
        codegen._inertia_declared_entry_pipeline_8616 = replace(entry, scope=replace(entry.scope))
    elif mutation == "bundle":
        codegen._inertia_declared_entry_pipeline_8616 = replace(
            entry, bundle=replace(entry.bundle, artifact=replace(entry.bundle.artifact)))
    else:
        projection = replace(projection, scoped_input=None)
    codegen._inertia_call_semantic_projection_8616 = projection

    def rebuilding(*args):
        raise LookupError("normal constructor reached")

    monkeypatch.setattr(owner, "scoped_call_semantic_input_8616", rebuilding)
    with pytest.raises(LookupError, match="normal constructor reached"):
        owner.apply_x86_16_call_stack_effects_8616(surface.project, codegen)


@pytest.mark.parametrize("mutation", ["current_ir", "current_ssa"])
def test_native_mutated_codegen_slots_rebuild_instead_of_reuse(monkeypatch, mutation):
    """Changed attached codegen artifacts enter ordinary rebuilding, never reuse."""
    from inertia.semantics import call_stack_effect_pipeline as owner

    surface, _source, codegen, _entry, projection = _semantics_attached_native()
    if mutation == "current_ir":
        codegen._inertia_vex_ir_artifact = replace(projection.outputs.function)
    else:
        codegen._inertia_vex_ir_function_ssa = replace(projection.function_ssa)

    def rebuilding(*args):
        raise LookupError("normal constructor reached")

    monkeypatch.setattr(owner, "scoped_call_semantic_input_8616", rebuilding)
    with pytest.raises(LookupError, match="normal constructor reached"):
        owner.apply_x86_16_call_stack_effects_8616(surface.project, codegen)


@pytest.mark.parametrize("mutation", ["forged_output", "forged_ssa"])
def test_native_forged_projection_refuses_reuse(mutation):
    """Content drift inside the retained projection fails output authentication."""
    from inertia.semantics import call_stack_effect_pipeline as owner

    surface, _source, codegen, _entry, projection = _semantics_attached_native()
    if mutation == "forged_output":
        changed = replace(projection.outputs.function, blocks=())
        codegen._inertia_vex_ir_artifact = changed
        codegen._inertia_call_semantic_projection_8616 = replace(
            projection, outputs=replace(projection.outputs, function=changed))
    else:
        changed = replace(
            projection.function_ssa, function_addr=projection.function_ssa.function_addr + 1)
        codegen._inertia_vex_ir_function_ssa = changed
        codegen._inertia_call_semantic_projection_8616 = replace(
            projection, function_ssa=changed)
    with pytest.raises(PipelineHardError):
        owner.apply_x86_16_call_stack_effects_8616(surface.project, codegen)


@pytest.mark.parametrize(
    "slot",
    ["ir", "ssa", "projection", "stage", "source", "delete_ir", "delete_source"],
)
def test_native_attachment_change_after_real_authentication_refuses(monkeypatch, slot):
    """A post-proof attachment swap or deletion can never launder a reuse."""
    from inertia.ir.function_ssa_registry import FunctionSSAArtifactStage8616
    from inertia.semantics import call_stack_effect_pipeline as owner
    from inertia.semantics.scoped_call_projection import ScopedCallSemanticInput8616

    surface, _source, codegen, _entry, projection = _semantics_attached_native()
    authenticate = ScopedCallSemanticInput8616.authenticates_outputs

    def replace_after_real_proof(*args):
        assert authenticate(*args)
        if slot == "ir":
            codegen._inertia_vex_ir_artifact = replace(projection.outputs.function)
        elif slot == "ssa":
            codegen._inertia_vex_ir_function_ssa = replace(projection.function_ssa)
        elif slot == "projection":
            codegen._inertia_call_semantic_projection_8616 = replace(projection)
        elif slot == "stage":
            codegen._inertia_vex_ir_function_ssa_stage_8616 = FunctionSSAArtifactStage8616.IR
        elif slot == "source":
            codegen._inertia_raw_vex_ir_artifact_8616 = replace(projection.source_ir)
        elif slot == "delete_ir":
            del codegen._inertia_vex_ir_artifact
        else:
            del codegen._inertia_raw_vex_ir_artifact_8616
        return True

    monkeypatch.setattr(
        ScopedCallSemanticInput8616, "authenticates_outputs", replace_after_real_proof)
    with pytest.raises(PipelineHardError):
        owner.apply_x86_16_call_stack_effects_8616(surface.project, codegen)


def _semantics_reattached_native():
    """Attach Semantics, then reattach the raw bundle like the public IR pass."""
    from inertia.ir.vex_import import apply_x86_16_vex_ir_artifact

    surface, source, codegen, entry, projection = _semantics_attached_native()
    apply_x86_16_vex_ir_artifact(surface.project, codegen)
    assert codegen._inertia_vex_ir_artifact is entry.bundle.artifact
    assert codegen._inertia_call_semantic_projection_8616 is projection
    return surface, source, codegen, entry, projection


def test_raw_reattach_restores_authenticated_semantics(monkeypatch):
    """IR -> Semantics restores the same projection after one fresh proof."""
    from inertia.ir.function_ssa_registry import FunctionSSAArtifactStage8616
    from inertia.semantics import call_stack_effect_pipeline as owner
    from inertia.semantics.scoped_call_projection import ScopedCallSemanticInput8616

    surface, _source, codegen, _entry, projection = _semantics_reattached_native()
    counts = {"constructor": 0, "outputs": 0}
    construct = owner.scoped_call_semantic_input_8616
    authenticate = ScopedCallSemanticInput8616.authenticates_outputs

    def counted_constructor(*args):
        counts["constructor"] += 1
        return construct(*args)

    def counted_outputs(*args):
        counts["outputs"] += 1
        return authenticate(*args)

    monkeypatch.setattr(owner, "scoped_call_semantic_input_8616", counted_constructor)
    monkeypatch.setattr(ScopedCallSemanticInput8616, "authenticates_outputs", counted_outputs)
    function = surface.project.kb.functions.function(
        addr=projection.source_ir.function_addr, create=False)
    assert owner.apply_x86_16_call_stack_effects_8616(surface.project, codegen) is False
    assert counts == {"constructor": 0, "outputs": 1}
    assert codegen._inertia_vex_ir_artifact is projection.outputs.function
    assert codegen._inertia_vex_ir_function_ssa is projection.function_ssa
    assert codegen._inertia_call_stack_effect_artifact_8616 is projection.effects
    assert codegen._inertia_call_output_artifact_8616 is projection.outputs
    assert codegen._inertia_call_semantic_projection_8616 is projection
    assert (codegen._inertia_vex_ir_function_ssa_stage_8616
            is FunctionSSAArtifactStage8616.SEMANTIC)
    info = function.info
    assert info["x86_16_vex_ir_function_ssa_stage"] == (
        FunctionSSAArtifactStage8616.SEMANTIC.value)
    assert info["x86_16_vex_ir_artifact"] == projection.outputs.function.to_dict()


@pytest.mark.parametrize(
    "mutation",
    ["current_ir", "current_ssa", "raw_ssa", "raw_source", "source_function"],
)
def test_raw_reattach_changed_surface_rebuilds(monkeypatch, mutation):
    """A raw surface that is not the exact retained bundle takes the constructor."""
    from inertia.semantics import call_stack_effect_pipeline as owner

    surface, _source, codegen, _entry, projection = _semantics_reattached_native()
    if mutation == "current_ir":
        codegen._inertia_vex_ir_artifact = replace(codegen._inertia_vex_ir_artifact)
    elif mutation == "current_ssa":
        codegen._inertia_vex_ir_function_ssa = replace(codegen._inertia_vex_ir_function_ssa)
    elif mutation == "raw_ssa":
        codegen._inertia_raw_vex_ir_function_ssa_8616 = replace(
            codegen._inertia_raw_vex_ir_function_ssa_8616)
    elif mutation == "raw_source":
        codegen._inertia_raw_vex_ir_artifact_8616 = replace(projection.source_ir)
    else:
        codegen._inertia_vex_ir_source_function_8616 = object()

    def rebuilding(*args):
        raise LookupError("normal constructor reached")

    monkeypatch.setattr(owner, "scoped_call_semantic_input_8616", rebuilding)
    with pytest.raises(LookupError, match="normal constructor reached"):
        owner.apply_x86_16_call_stack_effects_8616(surface.project, codegen)


@pytest.mark.parametrize("drift", ["native_bytes", "forged_outputs", "attachment_swap"])
def test_raw_reattach_proof_or_drift_refuses(monkeypatch, drift):
    """Mutated bytes, forged retained outputs or mid-proof swaps never restore."""
    from inertia.semantics import call_stack_effect_pipeline as owner
    from inertia.semantics.scoped_call_projection import ScopedCallSemanticInput8616

    surface, _source, codegen, _entry, projection = _semantics_reattached_native()
    original_ir = codegen._inertia_vex_ir_artifact
    original_ssa = codegen._inertia_vex_ir_function_ssa
    if drift == "native_bytes":
        surface.project.loader.memory.store(surface.boundary.addr + 1, b"\x00")
    elif drift == "forged_outputs":
        changed = replace(projection.outputs.function, blocks=())
        codegen._inertia_call_semantic_projection_8616 = replace(
            projection, outputs=replace(projection.outputs, function=changed))
        projection = codegen._inertia_call_semantic_projection_8616
    authenticate = ScopedCallSemanticInput8616.authenticates_outputs

    def swap_after_real_proof(*args):
        assert authenticate(*args)
        codegen._inertia_vex_ir_artifact = replace(projection.outputs.function)
        return True

    if drift == "attachment_swap":
        monkeypatch.setattr(
            ScopedCallSemanticInput8616, "authenticates_outputs", swap_after_real_proof)
    with pytest.raises(PipelineHardError):
        owner.apply_x86_16_call_stack_effects_8616(surface.project, codegen)
    assert codegen._inertia_vex_ir_function_ssa is original_ssa
    if drift != "attachment_swap":
        assert codegen._inertia_vex_ir_artifact is original_ir


def test_native_attachment_seal_unchanged_reuses(monkeypatch):
    """The real proof runs once and an unchanged seal still skips the constructor."""
    from inertia.semantics import call_stack_effect_pipeline as owner
    from inertia.semantics.scoped_call_projection import ScopedCallSemanticInput8616

    surface, _source, codegen, _entry, _projection = _semantics_attached_native()
    authenticate = ScopedCallSemanticInput8616.authenticates_outputs
    calls = {"outputs": 0}

    def real(*args):
        calls["outputs"] += 1
        assert authenticate(*args)
        return True

    def rebuilding(*args):
        raise LookupError("normal constructor reached")

    monkeypatch.setattr(ScopedCallSemanticInput8616, "authenticates_outputs", real)
    monkeypatch.setattr(owner, "scoped_call_semantic_input_8616", rebuilding)
    assert owner.apply_x86_16_call_stack_effects_8616(surface.project, codegen) is False
    assert calls["outputs"] == 1


@pytest.mark.parametrize(
    "swap", ["installed_source", "replaced_source", "retained_entry", "installed_bytes"],
)
def test_native_source_replacement_during_authentication_refuses(monkeypatch, swap):
    """Mid-authentication source or entry drift can never launder a reuse."""
    from inertia.semantics import call_stack_effect_pipeline as owner
    from inertia.semantics.scoped_call_projection import ScopedCallSemanticInput8616

    surface, source, codegen, entry, _projection = _semantics_attached_native()
    authenticate = ScopedCallSemanticInput8616.authenticates_outputs

    def drifting(*args):
        if swap == "installed_source":
            install_real16_invocation_source_8616(surface.project, None)
            return True
        if swap == "replaced_source":
            install_real16_invocation_source_8616(surface.project, replace(source))
            return True
        if swap == "retained_entry":
            codegen._inertia_declared_entry_pipeline_8616 = replace(entry)
            return True
        surface.project.loader.memory.store(surface.boundary.addr + 1, b"\x00")
        return authenticate(*args)

    monkeypatch.setattr(ScopedCallSemanticInput8616, "authenticates_outputs", drifting)
    with pytest.raises(PipelineHardError):
        owner.apply_x86_16_call_stack_effects_8616(surface.project, codegen)


def test_local_caller_authority_is_conditional_and_revocable() -> None:
    """A refused inventory can supply a scoped index without publishing a source."""
    surface, source = _installed()
    project = surface.project
    install_real16_invocation_source_8616(project, None)
    project._inertia_mz_static_invocation_request_8616 = SimpleNamespace(
        install=lambda _project: None,
        scoped_invocation_source_8616=lambda _project: source,
    )
    result = prepare_near_call_entry_pipeline_8616(project, surface.boundary)
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    assert result.entry is not None
    assert result.entry.source is source
    assert result.entry.authenticates(project)
    assert not result.entry.view.complete
    assert project._inertia_real16_invocation_source_8616 is None
    project._inertia_mz_static_invocation_request_8616 = None
    assert not result.entry.authenticates(project)


def test_native_entry_reports_typed_frontend_refusal(monkeypatch):
    """Keep the frontend's exact stop and coordinates in the CLI details."""
    from inertia.frontend.x86_16.near_call_entry_context import (
        NativeNearCallEntryFailure8616,
        NativeNearCallEntryRefusal8616,
    )
    from inertia.ir import near_call_entry_pipeline as owner

    surface, _ = _installed()
    reason = NativeNearCallEntryRefusal8616(
        NativeNearCallEntryFailure8616.SELECTOR_WINDOW_UNPROVED,
        callsite_addr=surface.context.premise.callsite_addr,
        callee_addr=surface.boundary.addr,
    )
    monkeypatch.setattr(owner, "bind_native_near_call_entry_8616", lambda *args, **kwargs: reason)
    result = owner.prepare_near_call_entry_pipeline_8616(surface.project, surface.boundary)
    assert result.entry is None
    assert result.entry_refusal is reason
    assert result.to_dict()["entry_refusal"] == reason.to_dict()
    assert result.stats.materialized_count == 0


@pytest.mark.parametrize("cause", ["REQUEST_EXPIRED", "CALLEE_INCOMPLETE"])
def test_call_preservation_refusal_retains_census_cause(monkeypatch, cause):
    """A failed census cannot authorize entry or erase its typed cause."""
    import json

    import inertia.ir.near_call_entry_pipeline as pipeline
    from inertia.ir.near_call_preservation import ConditionalNearCallPreservationFailure8616

    surface, _ = _installed()
    reason = ConditionalNearCallPreservationFailure8616[cause]
    monkeypatch.setattr(pipeline, "prove_near_call_preservation_census_8616", lambda *args, **kwargs: reason)
    result = prepare_near_call_entry_pipeline_8616(surface.project, surface.boundary)
    assert result.failure is pipeline.NearCallEntryPipelineFailure8616.CALL_PRESERVATION_UNPROVED
    assert result.entry is None
    assert result.preservation_failure is reason
    report = json.loads(json.dumps(result.to_dict()))
    assert report["preservation_failure"] == reason.value
    assert report["function_addr"] == surface.artifact.function_addr


def test_semantics_reports_entry_jump_refusal_and_failed_calls(monkeypatch):
    """Preserve the distinct path and call failures through JSON serialization."""
    import json

    from inertia.ir.entry_domain_call_preservation import EntryDomainCallPreservationFailure8616
    from inertia.ir.entry_jump_domain import EntryJumpDomainRefusal8616
    from inertia.ir.vex_import import IRFunctionArtifact, IRRefusal
    from inertia.pipeline.errors import PipelineHardError
    from inertia.semantics import call_stack_effect_pipeline as owner

    refusal = IRRefusal("terminal_jump_selector_window_unproved", "selector dependent", 0x4120)
    path = IRRefusal(EntryJumpDomainRefusal8616.CALL_ON_PATH.value, "no binding", 0x4120)
    call = {"callsite_addr": 0x4102,
            "failure": EntryDomainCallPreservationFailure8616.SELECTOR_WINDOW_UNPROVED.value}
    summary = {"entry_jump_domain": {"refusals": [path.to_dict()]},
               "entry_call_failures": [call]}
    source = IRFunctionArtifact(function_addr=0x4100, blocks=(), refusals=(refusal,), summary=summary)
    function = SimpleNamespace(addr=0x4100)
    codegen = SimpleNamespace(cfunc=function, _inertia_vex_ir_artifact=source)
    monkeypatch.setattr(owner, "codegen_function_8616", lambda *_: (function, function.addr))
    monkeypatch.setattr(owner, "scoped_call_semantic_input_8616", lambda *_: None)
    with pytest.raises(PipelineHardError) as error:
        owner.apply_x86_16_call_stack_effects_8616(SimpleNamespace(), codegen)
    details = json.loads(json.dumps(error.value.details))
    assert details["refusals"] == [refusal.to_dict()]
    assert details["entry_jump_refusals"] == [path.to_dict()]
    assert details["entry_call_failures"] == [call]


def _padded_source() -> tuple[Real16InvocationSource8616, DecodedDirectCallsite8616]:
    """One real call into NOP padding that the resolver labelled with the body entry."""
    import capstone

    from inertia.frontend.x86_16.frontend_direct_callsite_index import (
        DecodedDirectCallsiteIndex8616,
        DecodedDirectCallsiteIndexStats8616,
    )

    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    (call,) = tuple(decoder.disasm(bytes.fromhex("e8 04 00"), 0x1000))
    row = DecodedDirectCallsite8616(0x1000, (call,), 0, 0x1000, 0x1009)
    index = DecodedDirectCallsiteIndex8616(
        {0x009: (row,)}, DecodedDirectCallsiteIndexStats8616(1, 1, 1, 1, 0),
    )
    return Real16InvocationSource8616(object(), None, index), row


def test_incoming_rows_select_the_encoded_padded_destination() -> None:
    """The native entry contract asks for the address the CALL bytes reach."""
    from inertia.ir.near_call_entry_pipeline import _incoming_rows_8616

    source, row = _padded_source()
    assert _incoming_rows_8616(source, 0x1007) == (row,)
    assert _incoming_rows_8616(source, 0x1009) == ()
    assert _incoming_rows_8616(source, 0x1008) == ()


def test_caller_premise_offers_the_padded_row(monkeypatch, capsys) -> None:
    """A callee rooted at the padding entry is offered the rows that call it."""
    from types import SimpleNamespace

    from inertia.ir import entry_domain_call_preservation as preservation

    monkeypatch.setenv("INERTIA_DEBUG_TIMING", "1")
    source, row = _padded_source()
    project = SimpleNamespace()
    install_real16_invocation_source_8616(project, source)
    artifact = SimpleNamespace(function_addr=0x1007)
    # A bare project has no parent premise to transport, so the demand ends
    # without one; what is under test is the row it offers to the edge proof.
    assert preservation._caller_invocation_premise_8616(
        project, artifact, object(), 0x1003, (),
    ) is None
    trace = capsys.readouterr().err
    assert "caller-demand fn=0x1007 callsite=0x1003 source=True rows=1" in trace
    assert "edge callee=0x1007 callsite=0x1003 caller=0x1000 " in trace
    assert row.caller_start == 0x1000


_SECOND_CALLER = 0x1003
# The first caller's NOP filler becomes a second CALL of the root 0x1010.
# Both callsites sit in the paragraph below the root, so either caller gives
# the entry the same CS interval; a caller above the root widens it, and the
# root's own relative CALL then stops being selector-invariant.
_SECOND_CALLER_CODE = _CODE[:3] + bytes.fromhex("e80a00") + _CODE[6:]


def _undetailed_row(callsite: int, code: bytes, target: int) -> DecodedDirectCallsite8616:
    """A row the index selects whose instruction carries no decoded width evidence."""
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    (instruction,) = tuple(decoder.disasm(code[:3], callsite))
    return DecodedDirectCallsite8616(callsite, (instruction,), 0, callsite, target)


def _two_caller_surface(
    first: DecodedDirectCallsite8616 | None = None,
) -> tuple[object, Real16InvocationSource8616]:
    """The root 0x1010 is called from 0x1000 and 0x1003; rows are stored unsorted.

    ``first`` replaces the 0x1000 row.
    """
    surface = _surface(_SECOND_CALLER_CODE)
    (retained,) = surface.context.callsite_index.for_target(_ROOT)
    second = DecodedDirectCallsite8616(
        caller_start=_SECOND_CALLER,
        instructions=(_decode(_SECOND_CALLER_CODE[3:6], _SECOND_CALLER),),
        instruction_index=0,
        callsite_addr=_SECOND_CALLER,
        target_addr=_ROOT,
    )
    stats = DecodedDirectCallsiteIndexStats8616(2, 2, 2, 2, 0)
    index = DecodedDirectCallsiteIndex8616(
        {_ROOT & 0xFFFF: (second, retained if first is None else first)}, stats,
    )
    return surface, Real16InvocationSource8616(object(), None, index)


def test_shared_callee_binds_through_the_first_caller_that_proves() -> None:
    """Several callers give several conditional entries; the first that proves binds."""
    surface, source = _two_caller_surface()
    assert [row.callsite_addr for row in source.callsite_index.for_encoded_target(_ROOT)] == [
        0x1000, _SECOND_CALLER,
    ]
    install_real16_invocation_source_8616(surface.project, source)
    result = prepare_near_call_entry_pipeline_8616(surface.project, surface.boundary)
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    entry = result.entry
    assert entry is not None
    # Callsite order decides, never the order the rows are stored in.
    assert entry.incoming.callsite_addr == 0x1000
    assert entry.scope.context.callsite_addr == 0x1000
    assert result.stats.materialized_count == 1
    assert result.stats.failure_count == 0
    assert entry.authenticates(surface.project)


def test_caller_without_width_evidence_is_skipped_for_the_next_one() -> None:
    """A caller whose row cannot prove is not a refusal while another one proves."""
    surface, source = _two_caller_surface(_undetailed_row(0x1000, _CODE, _ROOT))
    install_real16_invocation_source_8616(surface.project, source)
    result = prepare_near_call_entry_pipeline_8616(surface.project, surface.boundary)
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    assert result.entry is not None
    assert result.entry.incoming.callsite_addr == _SECOND_CALLER
    assert result.entry.scope.context.callsite_addr == _SECOND_CALLER


def test_no_proving_caller_keeps_the_first_caller_refusal() -> None:
    """Without a proving row the first caller's typed refusal is retained."""
    surface, source = _two_caller_surface()
    surface.project.loader.memory.store(0x1002, b"\x01")
    surface.project.loader.memory.store(_SECOND_CALLER + 2, b"\x01")
    install_real16_invocation_source_8616(surface.project, source)
    result = prepare_near_call_entry_pipeline_8616(surface.project, surface.boundary)
    assert result.status is NearCallEntryPipelineStatus8616.REFUSED
    assert result.failure is NearCallEntryPipelineFailure8616.ENTRY_UNPROVED
    assert result.entry_refusal is not None
    assert result.entry_refusal.callsite_addr == 0x1000
    assert result.stats.materialized_count == 0


def test_pipeline_binds_through_one_named_caller() -> None:
    """A consumer naming one exact CALL gets the entry bound through that CALL's row."""
    surface, source = _two_caller_surface()
    install_real16_invocation_source_8616(surface.project, source)
    result = prepare_near_call_entry_pipeline_8616(
        surface.project, surface.boundary, callsite_addr=_SECOND_CALLER,
    )
    assert result.status is NearCallEntryPipelineStatus8616.CONDITIONAL, result.to_dict()
    assert result.entry is not None
    assert result.entry.incoming.callsite_addr == _SECOND_CALLER
    assert result.entry.scope.context.callsite_addr == _SECOND_CALLER
    # A named CALL whose row cannot prove is that CALL's refusal, never
    # another caller's entry.
    surface.project.loader.memory.store(_SECOND_CALLER + 2, b"\x01")
    refused = prepare_near_call_entry_pipeline_8616(
        surface.project, surface.boundary, callsite_addr=_SECOND_CALLER,
    )
    assert refused.status is NearCallEntryPipelineStatus8616.REFUSED
    assert refused.failure is NearCallEntryPipelineFailure8616.ENTRY_UNPROVED
    assert refused.entry_refusal is not None
    assert refused.entry_refusal.callsite_addr == _SECOND_CALLER
    # A CALL the index does not hold names no entry.
    missing = prepare_near_call_entry_pipeline_8616(
        surface.project, surface.boundary, callsite_addr=0x1015,
    )
    assert missing.status is NearCallEntryPipelineStatus8616.REFUSED
    assert missing.failure is NearCallEntryPipelineFailure8616.ENTRY_MISSING


def test_row_listed_twice_is_a_malformed_index_not_a_second_caller() -> None:
    """One retained row object listed twice stays an ambiguous index."""
    surface, source = _two_caller_surface()
    rows = source.callsite_index.for_encoded_target(_ROOT)
    duplicated = replace(
        source.callsite_index,
        _entries_by_normalized_target={_ROOT & 0xFFFF: rows + rows[:1]},
    )
    install_real16_invocation_source_8616(
        surface.project, replace(source, callsite_index=duplicated),
    )
    result = prepare_near_call_entry_pipeline_8616(surface.project, surface.boundary)
    assert result.status is NearCallEntryPipelineStatus8616.REFUSED
    assert result.failure is NearCallEntryPipelineFailure8616.ENTRY_AMBIGUOUS
    assert result.stats.materialized_count == 0


def test_pipeline_result_keeps_the_census_refusal(monkeypatch) -> None:
    """The census's CALL and owner causes reach the pipeline's typed result."""
    import json

    import inertia.ir.near_call_entry_pipeline as pipeline
    from inertia.ir.entry_domain_call_preservation import (
        EntryDomainCallPreservationFailure8616,
    )
    from inertia.ir.near_call_census import NearCallCensusRefusal8616
    from inertia.ir.near_call_preservation import (
        ConditionalNearCallPreservationFailure8616,
        ConditionalNearCallPreservationStats8616,
    )

    surface, _ = _installed()
    nested = pipeline.NearCallEntryPipelineResult8616(
        pipeline.NearCallEntryPipelineStatus8616.REFUSED,
        pipeline.NearCallEntryPipelineFailure8616.CALLEE_STATE_UNSOLVED, None,
        ConditionalNearCallPreservationStats8616(1, 1, 1, 0, 1), detail="solve refused",
    )
    refusal = NearCallCensusRefusal8616(
        ConditionalNearCallPreservationFailure8616.CALLEE_UNRESOLVED, 0x1010,
        callee_failure=EntryDomainCallPreservationFailure8616.DEPENDENCY_UNPROVEN,
        callee_entry_refusal=nested,
    )
    monkeypatch.setattr(
        pipeline, "prove_near_call_preservation_census_8616", lambda *args, **kwargs: refusal,
    )
    result = prepare_near_call_entry_pipeline_8616(surface.project, surface.boundary)
    assert result.failure is pipeline.NearCallEntryPipelineFailure8616.CALL_PRESERVATION_UNPROVED
    assert result.preservation_failure is ConditionalNearCallPreservationFailure8616.CALLEE_UNRESOLVED
    assert result.preservation_refusal is refusal
    # The callee's own refusal stays reachable from the caller's result.
    assert result.callee_entry_refusal is nested
    report = json.loads(json.dumps(result.to_dict()))
    assert report["preservation_refusal"] == {
        "failure": "near_call_preservation_callee_unresolved",
        "callsite_addr": 0x1010,
        "target_failure": None,
        "callee_failure": EntryDomainCallPreservationFailure8616.DEPENDENCY_UNPROVEN.value,
        "callee_entry_refusal": {
            "status": "refused", "failure": "callee_state_unsolved", "conditional_only": True,
            "function_addr": None, "detail": "solve refused",
            "stats": {"raw_fact_count": 1, "normalized_fact_count": 1, "classified_fact_count": 1,
                      "materialized_count": 0, "failure_count": 1},
        },
    }
