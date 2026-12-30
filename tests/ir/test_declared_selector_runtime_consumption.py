"""Weak selector scope never substitutes for a real caller/callee simulation."""
from dataclasses import replace
from types import SimpleNamespace
from typing import cast

import pytest

from inertia.frontend.x86_16.declared_function_entry import (
    DeclaredEntryReturn8616,
    DeclaredEntryReturnKind8616,
    DeclaredFunctionEntryAdmission8616,
    DeclaredFunctionEntrySpec8616,
)
from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    DecodedDirectCallsiteIndex8616,
    DecodedDirectCallsiteIndexStats8616,
)
from inertia.frontend.x86_16.frontend_function_boundary import ExactFunctionRangeBoundary8616
from inertia.ir import real16_invocation_domain as owner
from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr
from inertia.ir.declared_selector_invariant import (
    Cohort,
    DeclaredSegmentInvariant,
    DeclaredSelectorCallsite8616,
    InvariantStatus,
)
from inertia.ir.entry_domain_call_preservation import (
    EntryDomainCallPreservation8616,
    Real16InvocationSource8616,
)
from inertia.ir.ir_boundary_cfg import IRBoundaryCoverageResult8616
from inertia.ir.real16_path_memory8616 import PathMemory8616
from inertia.ir.segment_effect_closure import SegmentEffectClosureResult8616
from inertia.ir.segment_state import SegmentStateArtifact

pytestmark = pytest.mark.decompiler


@pytest.fixture
def surface():
    """Retained identities with mocked expensive producers, never a proof fixture."""
    project = object()
    boot = object()
    row = IRInstr('CALL', None, (), addr=0x1020)
    block = IRBlock(0x1020, (row,))
    artifact = IRFunctionArtifact(0x1020, (block,))
    boundary = ExactFunctionRangeBoundary8616(project, 0x1020, 3, {0x1020}, {0x1020}, ())
    spec = DeclaredFunctionEntrySpec8616(
        1, "", "", 0x100, 0x100, 0x20, 0x1020, 0x1023, "", "", False, {"ss": 0x100, "sp": 0x200}, (),
        DeclaredEntryReturn8616(DeclaredEntryReturnKind8616.NEAR, 0x100, 0x23),
    )
    admission = DeclaredFunctionEntryAdmission8616(spec, object(), object(), "", "")
    link = owner.DeclaredFunctionEntryLink8616(admission, artifact, boundary)
    index = DecodedDirectCallsiteIndex8616({}, DecodedDirectCallsiteIndexStats8616(0, 0, 0, 0, 0))
    source = Real16InvocationSource8616(boot, None, index)
    cohort = Cohort(1, 1, 1, 0)
    scope = DeclaredSegmentInvariant(
        InvariantStatus.PROVEN_CONDITIONAL, cohort, cohort, cohort, (), (), (), (),
        1, {'cs': 0x100}, 1, 1, 0x1020, admission,
        project=project, source=source, root_link=link,
    )
    projection = DeclaredSelectorCallsite8616(scope, block, row, 0x1020, 0x1040, 0x1023, 0x100)
    callee_artifact = IRFunctionArtifact(0x1040)
    callee_boundary = ExactFunctionRangeBoundary8616(project, 0x1040, 1, {0x1040}, {0x1040}, ())
    coverage = IRBoundaryCoverageResult8616(callee_artifact, callee_boundary, None, 1, 1, 1, 1, 0)
    callee = SegmentEffectClosureResult8616(
        coverage, SegmentStateArtifact({}, {}, {}), None, (), (), 1, 1, 1, 1, 0,
    )
    record = EntryDomainCallPreservation8616(
        artifact, boundary, block, row, index, None, callee, None,
        0x1020, 0x1040, None, 1, 1, 1, 1, 0, selector_binding=projection,
    )
    ctx = SimpleNamespace(project=project, boot=boot, chain=link, selector=0x100,
                          materialized_leaf=None, materialized_facts=set(), deadline=float("inf"),
                          callsite_addr=0x1090, prefix_capture_requested=True,
                          call_preservations=(), entry_call_preservations=(record,),
                          work_units=0, accounted_work_units=0, work_limit=100)
    return ctx, artifact, block, row, record, scope


def test_selector_scope_is_separate_and_requires_exact_root(surface):
    ctx, artifact, _block, _row, record, scope = surface
    assert owner._ctx_consuming_scope_8616(ctx, artifact, record) is None
    assert owner._selector_scope_for_proof_8616(record) is scope
    ctx.chain = replace(ctx.chain)
    assert owner._ctx_consuming_scope_8616(ctx, artifact, record) is owner._CTX_SCOPE_REFUSE_8616


@pytest.mark.parametrize('field', ['project', 'boot', 'selector'])
def test_foreign_incoming_authority_refuses(surface, field):
    ctx, artifact, _block, _row, record, _scope = surface
    setattr(ctx, field, object())
    assert owner._ctx_consuming_scope_8616(ctx, artifact, record) is owner._CTX_SCOPE_REFUSE_8616


def test_weak_record_never_uses_universal_complete(surface, monkeypatch):
    _ctx, _artifact, _block, _row, record, scope = surface
    monkeypatch.setattr(EntryDomainCallPreservation8616, 'complete_for', lambda *_: pytest.fail('universalized'))
    monkeypatch.setattr(EntryDomainCallPreservation8616, 'complete_for_selector', lambda self, actual: actual is scope)
    consumed = owner._consume_entry_call_record_8616(record, None, project_registers=False, selector_scope=scope)
    assert consumed is not None and consumed.selector_scope is scope and consumed.scope is None
    assert owner._consume_entry_call_record_8616(record, cast(owner.Real16InvocationDomain8616, object()),
        project_registers=False, selector_scope=scope) is None


def test_weak_boundary_still_runs_real_callee_simulation(surface, monkeypatch):
    ctx, artifact, block, row, record, scope = surface
    monkeypatch.setattr(EntryDomainCallPreservation8616, 'preserved_registers_for_selector',
                        lambda self, actual: ('cs',) if self is record and actual is scope else ())
    calls = []
    def simulate(actual_ctx, actual_record, seed):
        calls.append((actual_ctx, actual_record, seed))
        return owner.Real16InvocationFailure8616.CALLEE_WRITE_UNPROVEN
    monkeypatch.setattr(owner, '_simulate_callee_8616', simulate)
    registers = {'cs': 0x100, 'sp': 0x200, 'ax': 7}
    memory = PathMemory8616()
    assert owner._cross_call_8616(ctx, artifact, block, row, registers, memory) is owner.Real16InvocationFailure8616.CALLEE_WRITE_UNPROVEN
    assert len(calls) == 1
    actual_ctx, actual_record, seed = calls[0]
    assert actual_ctx is ctx and actual_record is record and seed.registers == registers


def test_changed_live_cs_refuses_before_simulation(surface, monkeypatch):
    ctx, artifact, block, row, record, scope = surface
    monkeypatch.setattr(EntryDomainCallPreservation8616, 'preserved_registers_for_selector',
                        lambda self, actual: ('cs',) if self is record and actual is scope else ())
    monkeypatch.setattr(owner, '_simulate_callee_8616', lambda *_: pytest.fail('foreign CS'))
    consumed = owner._consume_call_boundary_8616(ctx, artifact, block, row, project_registers=True)
    assert consumed is not None and consumed.proof is record and consumed.selector_scope is scope
    assert owner._cross_call_8616(ctx, artifact, block, row, {'cs': 0x101}, PathMemory8616()) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN


def test_weak_scope_disables_prefix_publication(surface):
    ctx, artifact, block, row, record, scope = surface
    owner._record_prefix_call_8616(ctx, artifact, block, row,
        owner._ConsumedCallBoundary8616(record, None, ('cs',), scope))
    assert not ctx.prefix_capture_requested


def test_weak_record_cannot_consume_conditional_callee(surface):
    """A selector premise cannot authenticate a callee's full invocation state."""
    from inertia.ir.entry_domain_call_preservation import _callee_complete_in_scope_8616

    _ctx, _artifact, _block, _row, record, _scope = surface
    conditional = replace(record.callee, state=SimpleNamespace(invocation_scope=object()))
    assert not _callee_complete_in_scope_8616(record, conditional)


def test_late_weak_authentication_refuses_effect_transport(surface, monkeypatch):
    """Simulation success cannot bypass fresh selector reauthentication."""
    _ctx, _artifact, _block, _row, record, scope = surface
    monkeypatch.setattr(EntryDomainCallPreservation8616, 'preserved_registers_for_selector', lambda *_: ())
    registers = {'cs': 0x100, 'sp': 0x200, 'ax': 7}
    memory = PathMemory8616(known={0x2000: 12})
    assert owner._reconcile_call_exit_8616(record, None, record.callee.return_block_addrs, {}, registers, memory,
        selector_scope=scope) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    assert registers == {'cs': 0x100, 'sp': 0x200, 'ax': 7}
    assert memory.known == {0x2000: 12}


def test_bare_proof_api_refuses_to_drop_weak_provenance(surface, monkeypatch):
    ctx, artifact, block, row, record, scope = surface
    monkeypatch.setattr(owner, '_consume_call_boundary_8616', lambda *_: owner._ConsumedCallBoundary8616(
        record, None, ('cs',), scope))
    assert owner._call_boundary_proof_8616(ctx, artifact, block, row) is None
