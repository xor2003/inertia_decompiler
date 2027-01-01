"""Conditional switch inventory requires authentic invocation discharge."""

from dataclasses import replace

import pytest

from inertia.frontend.x86_16.frontend_direct_callsite_index import build_boundary_direct_callsite_index_8616
from inertia.frontend.x86_16.frontend_function_boundary import mapped_entry_function_boundary_8616
from inertia.frontend.x86_16.frontend_instruction_reachability import ConditionalIndirectEdge8616
from inertia.ir import entry_domain_call_preservation as call_owner
from inertia.ir import real16_invocation_domain as census
from inertia.ir import scoped_indirect_target_view as view_owner
from inertia.ir.core import IRRefusal, IRValue, MemSpace
from inertia.ir.entry_domain_call_preservation import _scoped_callee_coverage_8616
from inertia.ir.function_ir_registry import FunctionIRArtifactVerdict8616, registered_function_ir_artifact_8616
from inertia.ir.invocation_indirect_target import discover_invocation_indirect_target_8616
from inertia.ir.ir_boundary_cfg import prove_scoped_ir_boundary_coverage_8616
from inertia.ir.scoped_indirect_target_view import prove_scoped_indirect_target_view_8616
from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616
from inertia.ir.segment_effect_closure import prove_segment_effect_closure_8616
from inertia.ir.segment_state import build_x86_16_segment_state_artifact
from inertia.ir.vex_import import raw_x86_16_function_bundle_8616
from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616
from inertia.semantics.direct_near_call_target_binding import _consume_direct_near_call_target_binding_from_decoded_8616
from tests.ir.test_invocation_indirect_target import _fixture

pytestmark = pytest.mark.decompiler


def _native_chain(parent, candidate=None):
    if parent is None:
        parent, _ = _fixture(2)
    project = parent.project
    caller, caller_boundary = census._retained_parent_census_surface_8616(parent)
    index = build_boundary_direct_callsite_index_8616(
        caller_boundary, direct_target_resolver=lambda instruction: resolve_direct_call_target_from_instruction_8616(project, instruction),
    )
    decoded = index.for_target(0x130A)[0]
    discovery = discover_invocation_indirect_target_8616(parent, decoded)
    premise = None
    if candidate is not None or discovery.return_spill is not None:
        from inertia.frontend.x86_16.frontend_near_return_continuation import prove_near_call_frame_premise_8616
        premise = prove_near_call_frame_premise_8616(decoded, index, 0x130A)
        edge = candidate if candidate is not None else discovery.boundary_edge(premise)
    else:
        edge = ConditionalIndirectEdge8616(discovery.block_addr, discovery.instruction_addr, discovery.target)
    boundary = mapped_entry_function_boundary_8616(project, 0x130A, premise=premise, conditional_edges=(edge,))
    assert boundary is not None
    bundle = raw_x86_16_function_bundle_8616(project, boundary)
    raw = bundle.artifact
    call_block = census._callsite_block_8616(caller, parent.callsite_addr)
    instruction = next(row for row in call_block.instrs if row.op == "CALL")
    binding = _consume_direct_near_call_target_binding_from_decoded_8616(
        project, block=call_block, instruction=instruction, decoded=decoded, invocation=parent,
        consumer=lambda current: current.complete,
    )
    assert binding.complete
    chain = census.Real16CallChainLink8616(
        parent, index, decoded, caller, caller_boundary, parent.callsite_call_state,
        raw, boundary, entry_binding=binding,
    )
    return parent, discovery, bundle, chain


def _native_view(mutation=None, *, parent=None):
    parent, discovery, bundle, chain = _native_chain(parent)
    assert discovery is not None
    project = parent.project
    raw, boundary = bundle.artifact, chain.callee_boundary
    scope = census.prove_real16_chained_invocation_domain_8616(
        project, None, raw.function_addr, boot=parent.boot, boot_recompute=parent.boot_recompute, chain=chain,
    )
    assert scope.complete, scope.failure
    if mutation == "changed_sp":
        discovery = replace(discovery, return_spill=replace(discovery.return_spill, exit_sp=0))
    elif mutation == "receipt":
        discovery = replace(discovery, target=discovery.target + 1)
    elif mutation == "native":
        project.loader.memory.store(discovery.instruction_addr, b"\x90")
    elif mutation == "raw_operand":
        terminal = next(block.instrs[-1] for block in raw.blocks if block.addr == discovery.block_addr)
        object.__setattr__(terminal, "args", (IRValue(MemSpace.CONST, const=discovery.target + 1, size=4),))
    elif mutation == "unrelated_refusal":
        block = next(block for block in raw.blocks if block.addr == discovery.block_addr)
        object.__setattr__(block, "refusals", (*block.refusals, IRRefusal("opaque_effect", "test unknown effect", block.addr)))
    view = prove_scoped_indirect_target_view_8616(
        project, raw, boundary, discovery, scope, bundle.terminal_evidence,
    )
    return view, scope


def test_actual_switch_scoped_projection_keeps_original_pending_body():
    view, scope = _native_view()
    assert view.failure is None
    projection = view.cfg_projection_for(scope)
    assert projection is not None
    assert projection.source_artifact is view.source_artifact
    assert projection.successors[0x1317] == (0x1323,)
    assert not any(projection.pending.values())
    assert any(block.refusals for block in view.source_artifact.blocks)


@pytest.mark.parametrize("mutation", ["receipt", "native", "raw_operand", "unrelated_refusal"])
def test_changed_indirect_evidence_refuses(mutation):
    view, scope = _native_view(mutation)
    assert view.failure is not None
    assert view.cfg_projection_for(scope) is None


def test_foreign_or_changed_scope_cannot_consume_view():
    view, scope = _native_view()
    assert view.failure is None
    assert view.cfg_projection_for(replace(scope, project=object())) is None
    object.__setattr__(scope, "failure_count", 1)
    assert view.cfg_projection_for(scope) is None


def test_late_declared_table_mutation_cannot_reuse_earlier_discovery(monkeypatch):
    """A fresh head-scope proof does not seal data only consumed by the JMP."""
    original = view_owner.prove_entry_jump_domains_8616
    parent, _ = _fixture(2)
    admission = parent.chain.admission
    mutations = []

    def mutate_after_proof(*args, **kwargs):
        proof = original(*args, **kwargs)
        mutations.append(proof)
        memory = tuple(
            replace(span, data=bytes.fromhex("1e0323031e032a03")) if span.address == 0x1339 else span
            for span in admission.spec.memory
        )
        object.__setattr__(admission.spec, "memory", memory)
        return proof

    monkeypatch.setattr(view_owner, "prove_entry_jump_domains_8616", mutate_after_proof)
    view, scope = _native_view(parent=parent)
    assert mutations
    assert view.failure is not None
    assert view.cfg_projection_for(scope) is None


def test_indirect_projection_proves_only_current_scoped_coverage():
    """An authenticated indirect theorem reaches coverage without universalizing it."""
    view, scope = _native_view()
    assert view.cfg_projection_for(scope) is not None
    result = prove_scoped_ir_boundary_coverage_8616(
        view.project, view.boundary, view.source_artifact, view,
    )
    assert result.complete_for(scope), result.failure
    assert not result.complete
    state = build_x86_16_segment_state_artifact(
        view.source_artifact, scoped_view=view, invocation_scope=scope,
    )
    closure = prove_segment_effect_closure_8616(result, state)
    assert closure.complete_for(scope), closure.failure
    assert not closure.complete
    assert not result.complete_for(replace(scope, project=object()))
    view.project.loader.memory.store(view.discovery.instruction_addr, b"\x90")
    assert not result.complete_for(scope)


def test_scoped_callee_coverage_consumes_indirect_theorem():
    """Callee coverage must discover the owned theorem for pending indirect edges."""
    view, scope = _native_view()
    result = _scoped_callee_coverage_8616(
        view.project, view.source_artifact, view.boundary, scope,
    )
    assert result is not None
    assert result.complete_for(scope), result.failure
    assert not result.complete
    view.project.loader.memory.store(view.discovery.instruction_addr, b"\x90")
    assert _scoped_callee_coverage_8616(
        view.project, view.source_artifact, view.boundary, scope,
    ) is None


@pytest.mark.parametrize("known_argument", [True, False], ids=("known", "unknown"))
@pytest.mark.parametrize("deferred", [False, True], ids=("bound", "deferred"))
def test_raw_callee_scope_discovers_only_proven_indirect_edges(known_argument: bool, deferred: bool):
    """On-demand intake may use a native singleton but must refuse unknown inputs."""
    parent, decoded = _fixture(2, known_argument=known_argument)
    project = parent.project
    link = parent.chain
    assert type(link) is census.DeclaredFunctionEntryLink8616
    def resolver(instruction):
        return resolve_direct_call_target_from_instruction_8616(project, instruction)
    index = build_boundary_direct_callsite_index_8616(link.boundary, direct_target_resolver=resolver)
    call_owner.install_real16_invocation_source_8616(
        project, call_owner.Real16InvocationSource8616(
            parent.boot, parent.boot_recompute, index, function_entries=(link.admission,),
        ),
    )
    parent = census.prove_real16_declared_function_entry_domain_8616(
        project, link, parent.callsite_addr, boot=parent.boot, boot_recompute=parent.boot_recompute,
    )
    assert parent.complete, parent.failure
    decoded = index.for_target(decoded.target_addr)[0]
    block = census._callsite_block_8616(link.artifact, parent.callsite_addr)
    instruction = next(row for row in block.instrs if row.op == "CALL")
    if deferred:
        binding, route, scope = call_owner._deferred_declared_raw_callee_scope_8616(
            project, link.artifact, link.boundary, block, instruction, decoded,
            decoded.target_addr, (),
        )
    else:
        binding = _consume_direct_near_call_target_binding_from_decoded_8616(
            project, block=block, instruction=instruction, decoded=decoded, invocation=parent,
            consumer=lambda current: current.complete,
        )
        assert binding.complete
        route, scope = call_owner._raw_callee_call_scope_8616(
            project, decoded.target_addr, decoded, parent, binding,
        )
    if known_argument:
        assert binding is not None and binding.complete
        assert route is call_owner._RawCalleeRoute8616.SCOPED_BODY
        assert scope is not None and scope.complete
        assert scope.coverage is None
        assert scope.chain.callee_boundary.conditional_edges
        assert scope.chain.callee_artifact.refusals
    else:
        assert route is call_owner._RawCalleeRoute8616.REFUSED
        assert scope is None
    assert registered_function_ir_artifact_8616(
        project, decoded.target_addr,
    ).verdict is not FunctionIRArtifactVerdict8616.PROVEN


def test_indirect_view_diagnostics_reauthenticate_before_reporting_edges():
    view, scope = _native_view()
    assert view.cfg_projection_for(None) is None
    receipt = view.to_dict()
    assert receipt["authenticated"] is True
    assert receipt["successors"][str(0x1317)] == [0x1323]
    object.__setattr__(scope, "failure_count", 1)
    stale = view.to_dict()
    assert stale["authenticated"] is False
    assert stale["successors"] == {}


def test_an_indirect_rediscovery_settles_once_per_traversal(monkeypatch):
    """One traversal walks a discovery once; the verdict dies with the traversal."""
    view, scope = _native_view()
    walks: list[object] = []
    original = view_owner.discover_invocation_indirect_target_8616
    monkeypatch.setattr(
        view_owner, "discover_invocation_indirect_target_8616",
        lambda invocation, call: (walks.append(call), original(invocation, call))[1],
    )
    with segment_call_dependency_traversal_scope_8616():
        for _ in range(3):
            assert view.cfg_projection_for(scope) is not None
        assert len(walks) == 1
    # No traversal, no settled verdict: the next use walks again.
    assert view.cfg_projection_for(scope) is not None
    assert len(walks) == 2


def test_a_settled_rediscovery_is_served_only_under_its_seed(monkeypatch):
    """The verdict is served while its seed authority holds; a change walks again."""
    view, scope = _native_view()
    invocation = view.discovery.invocation
    with segment_call_dependency_traversal_scope_8616():
        assert view.cfg_projection_for(scope) is not None
        # A walk would refuse from here on; the unchanged authority is still served.
        monkeypatch.setattr(view_owner, "discover_invocation_indirect_target_8616", lambda invocation, call: None)
        assert view.cfg_projection_for(scope) is not None
        # A changed seed authority sends the discovery back to its walk.
        object.__setattr__(invocation, "callsite_direction", True)
        assert view.cfg_projection_for(scope) is None


def test_a_settled_rediscovery_is_not_served_for_changed_bytes():
    """The view's own bytes are re-imported before a settled verdict is served."""
    view, scope = _native_view()
    with segment_call_dependency_traversal_scope_8616():
        assert view.cfg_projection_for(scope) is not None
        view.project.loader.memory.store(view.discovery.instruction_addr, b"\x90")
        assert view.cfg_projection_for(scope) is None


def test_leaf_closure_consumes_one_live_projection_per_check(monkeypatch):
    """Use the coverage projection once for exits, never after a new consumption begins."""
    view, scope = _native_view()
    coverage = prove_scoped_ir_boundary_coverage_8616(view.project, view.boundary, view.source_artifact, view)
    state = build_x86_16_segment_state_artifact(view.source_artifact, scoped_view=view, invocation_scope=scope)
    closure = prove_segment_effect_closure_8616(coverage, state)
    assert not state.call_preservations
    visits = []
    original = type(view).cfg_projection_for

    def observe(self, *args, **kwargs):
        visits.append(self)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(type(view), "cfg_projection_for", observe)
    with segment_call_dependency_traversal_scope_8616():
        for expected in (1, 2):
            assert closure.complete_for(scope)
            assert len(visits) == expected
        view.project.loader.memory.store(view.discovery.instruction_addr, b"\x90")
        assert not closure.complete_for(scope)


def test_leaf_closure_refuses_table_change_during_native_import(monkeypatch):
    """An unchanged code graph cannot seal a table premise revoked by the native producer."""
    parent, _ = _fixture(2)
    admission = parent.chain.admission
    view, scope = _native_view(parent=parent)
    coverage = prove_scoped_ir_boundary_coverage_8616(view.project, view.boundary, view.source_artifact, view)
    state = build_x86_16_segment_state_artifact(view.source_artifact, scoped_view=view, invocation_scope=scope)
    original = census.real16_native_census_import_8616
    changed = []

    def revoke(project, boundary):
        artifact = original(project, boundary)
        if boundary is view.boundary and not changed:
            changed.append(True)
            memory = tuple(
                replace(span, data=bytes.fromhex("1e0323031e032a03")) if span.address == 0x1339 else span
                for span in admission.spec.memory
            )
            object.__setattr__(admission.spec, "memory", memory)
        return artifact

    monkeypatch.setattr(census, "real16_native_census_import_8616", revoke)
    closure = prove_segment_effect_closure_8616(coverage, state)
    assert changed
    assert closure.failure is not None


def test_indirect_byte_selection_after_consumption_keeps_every_raw_block(monkeypatch):
    """Copying the full native surface needs no second control projection."""
    from types import SimpleNamespace

    from inertia.ir import real16_invocation_domain as domain

    view, scope = _native_view()
    source = view.source_artifact
    coverage = prove_scoped_ir_boundary_coverage_8616(view.project, view.boundary, source, view)
    state = build_x86_16_segment_state_artifact(source, scoped_view=view, invocation_scope=scope)
    closure = prove_segment_effect_closure_8616(coverage, state)
    assert closure.complete_for(scope)
    consumed = domain._ConsumedCallBoundary8616(SimpleNamespace(callee=closure), None, None)
    visits = []

    def refuse(self, *args, **kwargs):
        visits.append(self)
        return None

    monkeypatch.setattr(type(view), "cfg_projection_for", refuse)
    select = domain._callee_selected_native_blocks_8616
    assert select(closure, source, consumed) == frozenset(block.addr for block in source.blocks)
    assert not visits
    assert select(closure, source) is domain.Real16InvocationFailure8616.CALLEE_WRITE_UNPROVEN
    assert visits == [view]
    assert not closure.complete_for(scope)


@pytest.mark.parametrize("mutation", [None, "receipt", "native", "raw_operand", "unrelated_refusal", "changed_sp"])
def test_spill_exit_preserves_pending_raw_control(mutation):
    """Only fresh spill evidence under the bound call may project the terminal as RET."""
    from tests.ir.test_invocation_indirect_target import SWITCH

    code = bytes.fromhex("8f060002 8cd8 8ed8 83ec02 ff260002")
    parent, _ = _fixture(2, switch=code.ljust(len(SWITCH), b"\x90"))
    view, scope = _native_view(mutation, parent=parent)
    projection = view.cfg_projection_for(scope)
    if mutation is not None:
        assert projection is None
        return
    assert projection is not None
    assert projection.successors[0x130A] == ()
    assert not any(projection.pending.values())
    raw, = view.source_artifact.blocks
    assert raw.instrs[-1].op == "JMP" and raw.refusals
    effective, = projection.blocks
    assert effective.instrs[:-1] == raw.instrs[:-1]
    assert effective.instrs[-1].op == "RET" and effective.instrs[-1].args == ()


@pytest.mark.parametrize("body", ["8cd8 8ed8 83ec02", "8cd8 8ec0 be0002 bf1002 fc ac aa 08c0 75fa"])
def test_spill_exit_can_be_selected_as_a_nested_return(body):
    """A caller-bound exit needs both the terminal census and fresh projected RET."""
    from inertia.ir.real16_boot_return import _record, prove_nested_boot_return_8616
    from tests.ir.test_invocation_indirect_target import SWITCH

    code = bytes.fromhex("8f060002 " + body + " ff260002")
    parent, _ = _fixture(2, switch=code.ljust(len(SWITCH), b"\x90"))
    view, scope = _native_view(parent=parent)
    project = parent.project

    def resolver(row):
        return resolve_direct_call_target_from_instruction_8616(project, row)

    with segment_call_dependency_traversal_scope_8616() as traversal:
        with census.observe_invocation_censuses_8616() as observed:
            proved = prove_nested_boot_return_8616(project, scope.chain, resolver)
        exits = [row for row in observed if row.callsite_addr == view.discovery.instruction_addr]
        assert exits
        for row in exits:
            assert row.failure is None
            assert row.raw_fact_count == row.materialized_count > 0
            # The two-visit byte copy used 1401 units for 176 rows before exact replay.
            assert row.local_work_units <= 6 * row.raw_fact_count
        assert proved is not None and proved.complete
        assert proved.callsite_addr == view.discovery.instruction_addr
        assert not proved.infeasible_edges  # Both edges of the two-visit loop execute.
        before = traversal.census_work_units
        assert _record(project, scope.chain, proved, resolver) is not None
        assert traversal.census_work_units == before
        project.loader.memory.store(view.discovery.instruction_addr, b"\x90")
        assert prove_nested_boot_return_8616(project, scope.chain, resolver) is None
        assert _record(project, scope.chain, proved, resolver) is None


def test_spill_exit_never_chooses_an_unknown_branch():
    """Even an explicit candidate cannot supply missing control facts."""
    from inertia.frontend.x86_16.frontend_function_boundary import ConditionalReturnEdge8616
    from tests.ir.test_invocation_indirect_target import SWITCH

    code = bytes.fromhex("8f060002 09c0 7401 90 ff260002")
    parent, _ = _fixture(2, known_argument=False, switch=code.ljust(len(SWITCH), b"\x90"))
    candidate = ConditionalReturnEdge8616(0x1313, 0x1313, 0x1027, 0x1024, 0x200)
    _, discovery, _, chain = _native_chain(parent, candidate)
    assert discovery is None
    scope = census.prove_real16_chained_invocation_domain_8616(
        parent.project, None, candidate.instruction_addr,
        boot=parent.boot, boot_recompute=parent.boot_recompute, chain=chain,
    )
    assert scope.failure is census.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN
    assert not scope.infeasible_edges


def test_spill_exit_excludes_only_edges_never_taken_across_visits():
    """An edge taken on the last iteration survives all preceding exclusions."""
    visits = {(1, 1), (1, 2), (2, 4)}
    possible = visits | {(2, 3)}
    report = census.Real16EdgeFeasibility8616.from_terminal_path({1, 2, 4}, possible, visits, 5, 41)
    assert report.exact_path and report.converged
    assert report.infeasible_edges == ((2, 3),)
    assert report.proven_edges == 1 and report.evaluated_cjmps == 5
    assert report.work_units == 41


def test_spill_exit_reuses_candidate_but_replays_independent_proof():
    """Reuse the pending receipt by identity while still charging the first independent replay."""
    from inertia.ir.entry_domain_call_preservation import _indirect_callee_view_8616
    from tests.ir.test_invocation_indirect_target import SWITCH

    code = bytes.fromhex("8f060002 ff260002")
    parent, _ = _fixture(2, switch=code.ljust(len(SWITCH), b"\x90"))
    with segment_call_dependency_traversal_scope_8616() as traversal:
        parent, discovery, bundle, chain = _native_chain(parent)
        scope = census.prove_real16_chained_invocation_domain_8616(
            parent.project, None, discovery.instruction_addr, boot=parent.boot,
            boot_recompute=parent.boot_recompute, chain=chain,
        )
        assert scope.complete
        before = traversal.census_work_units
        view = _indirect_callee_view_8616(parent.project, bundle.artifact, chain.callee_boundary, scope)
        assert view is not None and view.complete_for(scope)
        assert traversal.census_work_units > before
        assert view.discovery is discovery
        parent.project.loader.memory.store(discovery.instruction_addr, b"\x90")
        assert not view.complete_for(scope)


def test_late_mirrored_refusal_change_revokes_an_indirect_view():
    """A matching raw block table cannot replace the original function refusal census."""
    view, scope = _native_view()
    raw = view.source_artifact
    assert view.cfg_projection_for(scope) is not None
    mirrored = next(item for block in raw.blocks for item in block.refusals)
    object.__setattr__(raw, "refusals", () if raw.refusals else (mirrored,))
    assert view_owner._effective_source(view) is None
    assert view.cfg_projection_for(scope) is None
