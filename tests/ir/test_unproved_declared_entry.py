"""Typed unproved declared entries retain the raw graph without a premise.

A valid declaration whose entry-domain proof produced no scope keeps its
authenticated raw artifact under ``UnprovedDeclaredEntry8616`` and is
consumed through the ordinary unscoped branches. Invalid admissions,
mutation, and removed declarations remain hard failures; nothing publishes
universal authority from the unproved state.
"""
from dataclasses import replace
from types import SimpleNamespace

import pytest

from inertia.ir.declared_entry_pipeline import (
    DeclaredEntryNonProof8616,
    DeclaredEntryPipeline8616,
    DeclaredEntryPremise8616,
    DeclaredSelectorWork8616,
    UnprovedDeclaredEntry8616,
    _retained_input_8616,
    declared_entry_non_proof_8616,
    declared_entry_non_proof_from_8616,
    drop_declared_entry_non_proof_8616,
    retain_declared_entry_non_proof_8616,
)
from inertia.ir.declared_selector_invariant import InvariantStatus, Obligation, ObligationKind
from inertia.ir.entry_domain_call_preservation import (
    EntryDomainCallPreservationFailure8616,
    install_real16_invocation_source_8616,
)
from inertia.ir.function_ir_registry import registered_function_ir_artifact_8616
from inertia.ir.scoped_function_ir_view import ScopedFunctionIRViewFailure8616
from inertia.pipeline.errors import PipelineHardError
from tests.ir.test_declared_entry_pipeline_attach import (
    _run_full_prefix,
    _run_initial_callbacks,
)
from tests.ir.test_declared_entry_pipeline_attach import installed_leaf as installed_leaf

pytestmark = pytest.mark.decompiler


def _refuse_scope(*args, **kwargs):
    """Force the optional entry-domain premise to produce no scope."""
    return None


@pytest.fixture
def unproved_leaf(installed_leaf, monkeypatch):
    """A valid declared leaf whose premise proof is unavailable."""
    monkeypatch.setattr(
        "inertia.ir.declared_entry_pipeline.prove_fresh_real16_declared_function_entry_domain_8616",
        _refuse_scope,
    )
    return installed_leaf


def test_unproved_entry_retains_raw_artifact_and_ordinary_refresh(unproved_leaf):
    """The typed non-proof record attaches raw IR; segment state stays unscoped."""
    project, codegen, _ = unproved_leaf
    before = registered_function_ir_artifact_8616(project, 0x1020)
    _run_initial_callbacks(project, codegen)
    entry = codegen._inertia_declared_entry_pipeline_8616
    assert type(entry) is UnprovedDeclaredEntry8616
    assert entry.premise is DeclaredEntryPremise8616.UNKNOWN_REFUSE
    assert entry.view.failure is ScopedFunctionIRViewFailure8616.SCOPE_ABSENT
    assert entry.view.source_artifact is entry.bundle.artifact
    state = codegen._inertia_segment_state_artifact
    assert state.invocation_scope is None
    assert state.scoped_view is None
    assert state.source_artifact is entry.bundle.artifact is codegen._inertia_vex_ir_artifact
    assert registered_function_ir_artifact_8616(project, 0x1020) == before


def test_unproved_entry_second_consume_keeps_identical_record(unproved_leaf):
    """The consumed non-proof record is identity-retained, never re-prepared."""
    project, codegen, _ = unproved_leaf
    _run_initial_callbacks(project, codegen)
    entry = codegen._inertia_declared_entry_pipeline_8616
    _run_initial_callbacks(project, codegen)
    assert codegen._inertia_declared_entry_pipeline_8616 is entry


def test_unproved_entry_full_prefix_keeps_raw_semantics(unproved_leaf, monkeypatch):
    """Unproved input never builds or publishes a semantic projection."""
    from inertia.semantics import call_stack_effect_pipeline as owner

    project, codegen, _ = unproved_leaf
    _run_full_prefix(project, codegen)
    entry = codegen._inertia_declared_entry_pipeline_8616
    assert type(entry) is UnprovedDeclaredEntry8616
    raw_ssa = codegen._inertia_vex_ir_function_ssa
    monkeypatch.setattr(owner, 'build_semantic_function_ssa_8616',
                        lambda *args, **kwargs: pytest.fail('unproved semantic construction'))
    assert owner.apply_x86_16_call_stack_effects_8616(project, codegen) is False
    assert codegen._inertia_vex_ir_function_ssa is raw_ssa
    assert codegen._inertia_vex_ir_artifact is entry.bundle.artifact
    assert not hasattr(codegen, '_inertia_call_semantic_projection_8616')


def test_scoped_call_input_returns_none_for_unproved_entry(unproved_leaf):
    """The Semantics constructor dispatches to no-scoped-input, never AttributeError."""
    from inertia.semantics.scoped_call_projection import scoped_call_semantic_input_8616

    project, codegen, _ = unproved_leaf
    _run_initial_callbacks(project, codegen)
    source_ir = codegen._inertia_vex_ir_artifact
    function = project.kb.functions.function(addr=source_ir.function_addr, create=False)
    assert scoped_call_semantic_input_8616(project, codegen, function, source_ir) is None


def test_clinic_scoped_control_rejects_unproved_entry(unproved_leaf):
    """The private scoped Clinic consumers refuse a non-proof entry loudly."""
    from inertia.frontend.x86_16.clinic_scoped_control import (
        prepare_clinic_scoped_partition_8616,
        transport_clinic_scoped_control_8616,
    )

    project, codegen, _ = unproved_leaf
    _run_initial_callbacks(project, codegen)
    entry = codegen._inertia_declared_entry_pipeline_8616
    clinic = SimpleNamespace()
    with pytest.raises(TypeError):
        prepare_clinic_scoped_partition_8616(clinic, entry)
    with pytest.raises(TypeError):
        transport_clinic_scoped_control_8616(clinic, entry)


@pytest.mark.parametrize('mutation', ['native', 'declaration', 'frame'])
def test_invalid_declared_premise_still_refuses(unproved_leaf, mutation):
    """The unproved leg never rescues a forged declaration or changed native."""
    project, codegen, source = unproved_leaf
    if mutation == 'native':
        project.loader.memory.store(0x1021, b'\x35')
    else:
        admission = source.function_entries[0]
        spec = replace(admission.spec, memory=()) if mutation == 'frame' else replace(
            admission.spec, native_sha256='0' * 64)
        invalid = replace(source, function_entries=(replace(admission, spec=spec),))
        project._inertia_real16_invocation_source_8616 = invalid
    with pytest.raises(PipelineHardError):
        _run_initial_callbacks(project, codegen)
    assert not hasattr(codegen, '_inertia_segment_state_artifact')


def test_removed_consumed_declaration_cannot_fall_back(unproved_leaf):
    """A consumed unproved declaration cannot silently revert to unscoped."""
    project, codegen, _ = unproved_leaf
    _run_initial_callbacks(project, codegen)
    install_real16_invocation_source_8616(project, None)
    with pytest.raises(PipelineHardError, match='declaration changed'):
        _run_initial_callbacks(project, codegen)


def test_unproved_entry_never_publishes_universal_authority(unproved_leaf):
    """No project registry gains universal IR/SSA from the unproved state."""
    from inertia.ir.function_ssa_registry import registered_function_ssa_artifact_8616

    project, codegen, _ = unproved_leaf
    before_ir = registered_function_ir_artifact_8616(project, 0x1020)
    before_ssa = registered_function_ssa_artifact_8616(project, 0x1020)
    _run_full_prefix(project, codegen)
    assert registered_function_ir_artifact_8616(project, 0x1020) == before_ir
    assert registered_function_ssa_artifact_8616(project, 0x1020) == before_ssa


def test_malformed_retained_input_still_typeerrors(installed_leaf):
    """A foreign retained record remains a typed failure, not a fallback."""
    _project, codegen, _source = installed_leaf
    codegen._inertia_declared_entry_pipeline_8616 = object()
    with pytest.raises(TypeError):
        _retained_input_8616(codegen)


def test_proven_leaf_contract_unchanged(installed_leaf):
    """The proven record keeps its scope/view contract and typed status."""
    project, codegen, _ = installed_leaf
    _run_initial_callbacks(project, codegen)
    entry = codegen._inertia_declared_entry_pipeline_8616
    assert type(entry) is DeclaredEntryPipeline8616
    assert entry.premise is DeclaredEntryPremise8616.PROVEN_CONDITIONAL
    state = codegen._inertia_segment_state_artifact
    assert state.invocation_scope is entry.scope
    assert state.scoped_view is entry.view


def test_unproved_premise_cannot_be_relabelled(unproved_leaf):
    """The record type determines its diagnostic status."""
    project, codegen, _ = unproved_leaf
    _run_initial_callbacks(project, codegen)
    entry = codegen._inertia_declared_entry_pipeline_8616
    with pytest.raises(TypeError):
        replace(entry, premise=DeclaredEntryPremise8616.PROVEN_CONDITIONAL)
    function = project.kb.functions.function(addr=0x1020, create=False)
    assert function.info['x86_16_declared_entry']['premise'] == 'unknown_refuse'
    assert function.info['x86_16_declared_entry']['failure'] == entry.view.failure.value


def test_unproved_semantics_rejects_replaced_raw_source(unproved_leaf):
    """Private continuation cannot consume a different raw body."""
    from inertia.semantics.call_stack_effect_pipeline import apply_x86_16_call_stack_effects_8616

    project, codegen, _ = unproved_leaf
    _run_initial_callbacks(project, codegen)
    entry = codegen._inertia_declared_entry_pipeline_8616
    codegen._inertia_declared_entry_pipeline_8616 = replace(
        entry, bundle=replace(entry.bundle, artifact=replace(entry.bundle.artifact)))
    with pytest.raises(PipelineHardError, match='authenticated raw source'):
        apply_x86_16_call_stack_effects_8616(project, codegen)


def test_unproved_entry_rejects_failed_boot_replay(unproved_leaf):
    """Unavailable proof cannot rescue a boot that fails source replay."""
    project, codegen, source = unproved_leaf
    project._inertia_real16_invocation_source_8616 = replace(source, boot_recompute=lambda _: None)
    with pytest.raises(PipelineHardError):
        _run_initial_callbacks(project, codegen)


def test_unproved_entry_retains_its_non_proof_on_the_project(unproved_leaf):
    """Preparing an unproved entry keeps why no scope exists beside its intake."""
    project, codegen, _source = unproved_leaf
    assert declared_entry_non_proof_8616(project, 0x1020) is None
    _run_initial_callbacks(project, codegen)
    entry = codegen._inertia_declared_entry_pipeline_8616
    record = declared_entry_non_proof_8616(project, 0x1020)
    assert record is not None
    assert record.function_addr == 0x1020
    assert record.view_failure == entry.view.failure.value == "scope_absent"
    assert declared_entry_non_proof_8616(project, 0x1021) is None
    # The second consume keeps the identical input, so the non-proof says the same.
    _run_initial_callbacks(project, codegen)
    assert declared_entry_non_proof_8616(project, 0x1020) == record


def test_non_proof_projects_open_obligations_and_failed_call_preservations():
    """The diagnostic names each open obligation, each failed call with its callee and the budgets."""
    scope = SimpleNamespace(
        status=InvariantStatus.REFUSED,
        work_units=10, shared_work_units=42, scoped_call_preservations=(SimpleNamespace(callsite_addr=0x22C0),),
        obligations=(
            Obligation(ObligationKind.DEADLINE_EXCEEDED, 0x228E, 0x22D7, "census deadline exceeded"),
            Obligation(ObligationKind.SEGMENT_WRITE, 0x228E, 0x22A0),
        ),
    )
    proven = SimpleNamespace(callsite_addr=0x22C0, target_addr=0x1F60, failure=None)
    refused = SimpleNamespace(
        callsite_addr=0x22D7,
        target_addr=0x2088,
        failure=EntryDomainCallPreservationFailure8616.BUDGET_EXHAUSTED,
    )
    entry = SimpleNamespace(
        selector_scope=scope,
        call_preservations=(proven, refused),
        view=SimpleNamespace(failure=ScopedFunctionIRViewFailure8616.SCOPE_ABSENT),
    )

    record = declared_entry_non_proof_from_8616(0x228E, entry)

    assert record == DeclaredEntryNonProof8616(
        0x228E,
        "refused",
        (
            {
                "kind": "deadline_exceeded",
                "function_addr": 0x228E,
                "instruction_addr": 0x22D7,
                "detail": "census deadline exceeded",
            },
            {"kind": "segment_write", "function_addr": 0x228E, "instruction_addr": 0x22A0, "detail": ""},
        ),
        ({"callsite_addr": 0x22D7, "callee": 0x2088, "failure": "entry_domain_call_budget_exhausted"},),
        "scope_absent",
        DeclaredSelectorWork8616(10, 42, (0x22C0,)),
    )
    assert record.to_dict() == {
        "selector_status": "refused",
        "obligations": [
            {
                "kind": "deadline_exceeded",
                "function_addr": 0x228E,
                "instruction_addr": 0x22D7,
                "detail": "census deadline exceeded",
            },
            {"kind": "segment_write", "function_addr": 0x228E, "instruction_addr": 0x22A0, "detail": ""},
        ],
        "call_preservations": [
            {"callsite_addr": 0x22D7, "callee": 0x2088, "failure": "entry_domain_call_budget_exhausted"},
        ],
        "callee": [0x2088],
        "deadline": {"selector_budget_obligations": ["deadline_exceeded"], "call_budget_exhausted": 1,
                     "work_units": 10, "shared_work_units": 42},
        "selector_scoped_callsites": (0x22C0,),
        "view_failure": "scope_absent",
    }


def test_non_proof_without_a_selector_proof_invents_nothing():
    """No selector proof leaves its status unset; a proven call preservation is no failure."""
    entry = SimpleNamespace(
        selector_scope=None,
        call_preservations=(SimpleNamespace(callsite_addr=0x22C0, target_addr=None, failure=None),),
        view=SimpleNamespace(failure=None),
    )

    record = declared_entry_non_proof_from_8616(0x228E, entry)

    assert record == DeclaredEntryNonProof8616(0x228E, None, (), (), None)
    assert record.to_dict() == {
        "selector_status": None,
        "obligations": [],
        "call_preservations": [],
        "callee": [],
        "deadline": {"selector_budget_obligations": [], "call_budget_exhausted": 0},
        "view_failure": None,
    }


def test_non_proof_retention_is_typed_and_addressed(installed_leaf):
    """Only a typed non-proof is retained, for its own function only, until dropped."""
    project, _codegen, _source = installed_leaf
    record = DeclaredEntryNonProof8616(0x1020, "refused", (), (), "scope_absent")
    with pytest.raises(TypeError):
        retain_declared_entry_non_proof_8616(project, object())
    assert declared_entry_non_proof_8616(project, 0x1020) is None

    retain_declared_entry_non_proof_8616(project, record)
    assert declared_entry_non_proof_8616(project, 0x1020) is record
    assert declared_entry_non_proof_8616(project, 0x1021) is None

    drop_declared_entry_non_proof_8616(project, 0x1020)
    assert declared_entry_non_proof_8616(project, 0x1020) is None
    drop_declared_entry_non_proof_8616(project, 0x1020)


def test_proven_intake_drops_the_stale_non_proof(installed_leaf):
    """A proven pipeline retained for the same address removes the earlier non-proof."""
    project, codegen, _source = installed_leaf
    retain_declared_entry_non_proof_8616(
        project, DeclaredEntryNonProof8616(0x1020, "refused", (), (), "scope_absent"),
    )

    _run_initial_callbacks(project, codegen)

    assert type(codegen._inertia_declared_entry_pipeline_8616) is DeclaredEntryPipeline8616
    assert declared_entry_non_proof_8616(project, 0x1020) is None


def test_selector_evidence_distinguishes_local_records_from_admitted_calls():
    """Partial collection must not look like preservation available to a jump proof."""
    from inertia.ir.declared_entry_pipeline import declared_selector_evidence_8616

    scope = SimpleNamespace(
        status=InvariantStatus.REFUSED, work_units=10, shared_work_units=41,
        scoped_call_preservations=(SimpleNamespace(callsite_addr=0x1010),),
        obligations=(
            Obligation(ObligationKind.BUDGET_EXCEEDED, 0x1000, None),
            Obligation(ObligationKind.DEADLINE_EXCEEDED, 0x1000, 0x1020, "expired"),
        ),
    )
    evidence = declared_selector_evidence_8616(scope)
    assert evidence["selector_scoped_callsites"] == (0x1010,)
    assert "call_preservations" not in evidence
    assert evidence["obligations"][1]["instruction_addr"] == 0x1020
    assert evidence["deadline"] == {
        "selector_budget_obligations": ["budget_exceeded", "deadline_exceeded"],
        "work_units": 10, "shared_work_units": 41,
    }
    assert declared_selector_evidence_8616(None) == {}
