"""Forward declared callee closes its conditional raw body through the caller entry."""
import hashlib
import io
import time
from dataclasses import replace

import angr
import pytest

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.bootstrap import apply_x86_16_bootstrap
from inertia.frontend.x86_16.declared_function_entry import admit_declared_function_entry_8616
from inertia.frontend.x86_16.frontend_direct_callsite_index import build_boundary_direct_callsite_index_8616
from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
from inertia.ir import entry_domain_call_preservation as owner
from inertia.ir.direct_evidence_deadline import direct_evidence_deadline_scope_8616
from inertia.ir.function_ir_registry import FunctionIRArtifactVerdict8616, registered_function_ir_artifact_8616
from inertia.ir.native_import_surface_cache import native_import_request_8616
from inertia.ir.real16_invocation_domain import Real16CallChainLink8616, real16_native_census_import_8616
from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616
from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616
from tests.ir.test_declared_function_entry_domain import _recompute, _world
from tools.dosunit.runtime.real16_program_boot import program_from_mz_bytes
from tools.dosunit.runtime.real16_replay_model import LinearRange

pytestmark = pytest.mark.decompiler


def _forward_world(argument=0x1234, declared=True, guarded=False, known_argument=True, helper_bytes=None,
                   caller_bytes=None, leaf_bytes=b"\xc3", probe_bytes=None):
    apply_x86_16_bootstrap()
    _project,original,old_link = _world()
    argument_setup = b'\xb8' + argument.to_bytes(2,'little') if known_argument else bytes.fromhex('a10080')
    caller = caller_bytes if caller_bytes is not None else argument_setup + bytes.fromhex('e80a00e80700c3')
    # A forward stack helper returns through its popped near-call frame.
    # Its DOS-service failure path is unreachable only for nonzero AX.
    helper = helper_bytes if helper_bytes is not None else bytes.fromhex('5985c07402ffe1cd21c3' if guarded else '59ffe1')
    source = bytearray(original.source)
    source[0x60:0x60+len(caller)] = caller
    source[0x70:0x70+len(helper)] = helper
    source[0x90:0x90+len(leaf_bytes)] = leaf_bytes
    probe_ranges = ()
    if probe_bytes is not None:
        assert 0 < len(probe_bytes) <= 0x18
        assert not any(source[0x28:0x28+len(probe_bytes)])
        source[0x28:0x28+len(probe_bytes)] = probe_bytes
        probe_ranges = (LinearRange(0x1008, len(probe_bytes)),)
    boot = program_from_mz_bytes(bytes(source),original.environment,code_ranges=(
        LinearRange(0x1000,2),*probe_ranges,LinearRange(0x1040,len(caller)),LinearRange(0x1050,len(helper)),LinearRange(0x1070,len(leaf_bytes)),
    ))
    module = boot.image.chunks[0][1]
    project = angr.Project(io.BytesIO(module),main_opts={
        'backend':'blob','arch':Arch86_16(),'base_addr':0x1000,'entry_point':0x1000,
    },auto_load_libs=False)
    boundary = exact_function_range_boundary_8616(project,0x1040,0x1040+len(caller))
    assert boundary is not None
    artifact = real16_native_census_import_8616(project,boundary)
    assert artifact is not None
    spec = replace(old_link.admission.spec,source_sha256=hashlib.sha256(boot.source).hexdigest(),
        relocated_sha256=hashlib.sha256(module).hexdigest(),native_sha256=hashlib.sha256(caller).hexdigest(),
        entry_offset=0x40,range_start=0x1040,range_end=0x1040+len(caller))
    admission = admit_declared_function_entry_8616(spec,source=boot.source,loaded_module=module,
        environment_sha256=spec.environment_sha256)
    def resolver(instruction):
        return resolve_direct_call_target_from_instruction_8616(project,instruction)
    index = build_boundary_direct_callsite_index_8616(boundary,direct_target_resolver=resolver)
    owner.install_real16_invocation_source_8616(project,owner.Real16InvocationSource8616(
        boot,_recompute,index,function_entries=(admission,) if declared else (),
    ))
    return project,boot,artifact,boundary,resolver,admission


@pytest.fixture
def calls_with_forward_helper():
    return _forward_world()


def _collect(world):
    project,_boot,artifact,boundary,resolver,_admission=world
    with direct_evidence_deadline_scope_8616(project,time.monotonic()+20),native_import_request_8616():
        return owner.collect_entry_domain_call_preservations_8616(project,artifact,boundary,direct_target_resolver=resolver)


def test_forward_helper_closes_conditional_body_through_declared_entry(calls_with_forward_helper):
    project,_boot,_artifact,_boundary,_resolver,_admission=calls_with_forward_helper
    assert registered_function_ir_artifact_8616(project,0x1050).verdict is FunctionIRArtifactVerdict8616.UNKNOWN_REFUSE
    records=_collect(calls_with_forward_helper)
    assert len(records)==2 and all(record.failure is None for record in records), [record.failure for record in records]
    first=records[0]
    callee=first.callee
    assert callee is not None
    scope=callee.state.invocation_scope
    assert scope is not None and isinstance(scope.chain,Real16CallChainLink8616)
    assert first.required_scope is not scope
    raw=callee.coverage.artifact
    assert raw is scope.chain.callee_artifact
    assert callee.state.scoped_view is not None and callee.state.scoped_view.source_artifact is raw
    assert any(block.refusals for block in raw.blocks)
    assert registered_function_ir_artifact_8616(project,0x1050).verdict is FunctionIRArtifactVerdict8616.UNKNOWN_REFUSE


def test_forward_helper_without_declared_entry_refuses():
    records = _collect(_forward_world(declared=False))
    assert len(records) == 2
    assert all(record.binding is not None and record.binding.failure is None for record in records)
    assert all(record.failure is owner.EntryDomainCallPreservationFailure8616.CALLEE_INCOMPLETE for record in records)
    assert all(record.materialized_count == 0 for record in records)


def test_return_projection_refuses_changed_native_helper(calls_with_forward_helper):
    from inertia.ir.real16_invocation_domain import _projected_callee_return_rows_8616

    project, *_rest = calls_with_forward_helper
    records = _collect(calls_with_forward_helper)
    callee = records[0].callee
    assert callee is not None and records[0].failure is None
    assert _projected_callee_return_rows_8616(callee)
    # Change JMP CX to JMP DX. The old scope must not authorize this return.
    project.loader.memory.store(0x1051, bytes.fromhex('ffe2'))
    assert _projected_callee_return_rows_8616(callee) is None


@pytest.mark.parametrize('known_argument', [True, False])
def test_reachable_or_unknown_external_service_requires_effect_proof(known_argument):
    records = _collect(_forward_world(0,guarded=True,known_argument=known_argument))
    assert records[0].failure is owner.EntryDomainCallPreservationFailure8616.DEPENDENCY_UNPROVEN
    assert records[1].failure is owner.EntryDomainCallPreservationFailure8616.CALLEE_INCOMPLETE
    assert all(record.materialized_count == 0 for record in records)


def test_guarded_return_excludes_service_only_with_authenticated_dead_edge():
    records = _collect(_forward_world(0x1234,guarded=True))
    assert len(records) == 2
    assert all(record.failure is None for record in records), [record.failure for record in records]
    for record in records:
        assert record.callee is not None
        assert not record.callee.callsite_addrs
        assert record.callee.coverage.scoped_view.reachability_domain is not None


@pytest.mark.parametrize('omit_live', [False, True])
def test_scoped_callee_native_copy_excludes_dead_blocks_but_censuses_their_bytes(monkeypatch, omit_live):
    from inertia.ir import real16_invocation_domain as domain

    selections = []
    censused = set()
    active = False
    selected_native = domain._callee_selected_native_blocks_8616
    census = domain._census_block_bytes_8616
    callee_census = domain._census_callee_bytes_8616
    copied = []

    def census_callee(ctx, proof, consumed=None):
        nonlocal active
        active = True
        try:
            result = callee_census(ctx, proof, consumed)
            if result is None and 0x1050 in ctx.native_blocks:
                copied.append(frozenset(ctx.native_blocks[0x1050]))
            return result
        finally:
            active = False

    def select(callee, artifact, consumed=None):
        chosen = selected_native(callee, artifact, consumed)
        if active and artifact.function_addr == 0x1050:
            selections.append(chosen)
            if omit_live and isinstance(chosen, frozenset):
                return frozenset()
        return chosen

    def census_bytes(ctx, block, **kwargs):
        if active:
            censused.add(block.addr)
        return census(ctx, block, **kwargs)

    monkeypatch.setattr(domain, '_callee_selected_native_blocks_8616', select)
    monkeypatch.setattr(domain, '_census_block_bytes_8616', census_bytes)
    monkeypatch.setattr(domain, '_census_callee_bytes_8616', census_callee)
    records = _collect(_forward_world(0x1234, guarded=True))
    if omit_live:
        assert selections and any(row.failure is not None for row in records)
        return
    assert len(records) == 2 and all(row.failure is None for row in records)
    callee = records[0].callee
    assert callee is not None
    projection = callee.coverage.scoped_view.cfg_projection_for(callee.state.invocation_scope)
    assert projection is not None and projection.unreachable_block_addrs
    live = frozenset(block.addr for block in callee.coverage.artifact.blocks) - projection.unreachable_block_addrs
    assert live in selections and live in copied
    assert projection.unreachable_block_addrs <= censused


def test_native_return_snapshot_detaches_facts_without_copying_decoder_handles(calls_with_forward_helper):
    from inertia.ir.ir_boundary_cfg import _native_boundary_facts_8616

    project,_boot,_artifact,boundary,resolver,_admission = calls_with_forward_helper
    index = build_boundary_direct_callsite_index_8616(boundary,direct_target_resolver=resolver)
    callee = owner._scoped_callee_boundary_8616(project,0x1050,index.for_target(0x1050)[0])
    assert callee is not None and callee.near_return_continuations is not None
    continuation = callee.near_return_continuations
    assert continuation.premise is not None
    captured = _native_boundary_facts_8616(callee)
    assert captured == _native_boundary_facts_8616(callee)
    object.__setattr__(continuation,'raw_fact_count',continuation.raw_fact_count+1)
    assert captured != _native_boundary_facts_8616(callee)


def test_resolution_scope_holds_session_across_collections() -> None:
    """Parent red: one session (and its retained closures) per preparation.

    Each root collection drops its resolution session in a ``finally``, so
    the preparation's second round re-proved every shared callee closure
    from a fresh budget. Inside the scope the first root session stays
    installed; nested scopes are reentrant; the session and hold flag are
    dropped at scope exit.
    """
    from types import SimpleNamespace

    from inertia.ir.entry_domain_call_preservation import (
        _active_resolution_8616,
        _CalleeResolution8616,
        entry_domain_call_resolution_scope_8616,
    )

    project = SimpleNamespace()
    assert _active_resolution_8616(project) is None

    with entry_domain_call_resolution_scope_8616(project):
        # Simulate the first root collection installing its session.
        project._inertia_entry_domain_call_resolution_8616 = _CalleeResolution8616(
            resolver=None,
        )
        first = _active_resolution_8616(project)
        assert first is not None
        with entry_domain_call_resolution_scope_8616(project):
            assert _active_resolution_8616(project) is first
        assert _active_resolution_8616(project) is first

    assert _active_resolution_8616(project) is None
    assert project._inertia_entry_domain_resolution_hold_8616 == 0


@pytest.mark.parametrize("offset", (0x50, 0x70))
def test_indirect_call_reads_target_before_writing_its_return_word(offset):
    """A stack-relative CALL can overwrite the very word that supplied its target."""
    from inertia.ir.real16_invocation_domain import (
        DeclaredFunctionEntryLink8616,
        prove_real16_declared_function_entry_domain_8616,
    )

    caller = bytes.fromhex("8bec c746fe") + offset.to_bytes(2, "little") + bytes.fromhex("ff56fe c3")
    project, boot, artifact, boundary, _, admission = _forward_world(caller_bytes=caller)
    with native_import_request_8616():
        domain = prove_real16_declared_function_entry_domain_8616(
            project, DeclaredFunctionEntryLink8616(admission, artifact, boundary), 0x1047,
            boot=boot, boot_recompute=_recompute,
        )
        assert domain.complete, (domain.failure, domain.refusal_site)
        registers = dict(domain.callsite_call_state)
        assert registers["ip"] == offset
        assert registers["sp"] == (registers["bp"] - 2) & 0xffff
        address = registers["ss"] * 16 + registers["sp"]
        memory = dict(domain.callsite_memory.known)
        assert memory[address] | (memory[address + 1] << 8) == 0x4a
        registers["ip"] = 0x4a
        assert not replace(domain, callsite_call_state=tuple(sorted(registers.items()))).complete
        from inertia.semantics.scoped_near_memory_target import (
            ScopedNearMemoryTarget8616,
            prove_scoped_near_memory_target_8616,
        )

        target = prove_scoped_near_memory_target_8616(domain)
        assert isinstance(target, ScopedNearMemoryTarget8616)
        assert (target.callsite_addr, target.selector, target.offset, target.target_addr, target.encoded) == (
            0x1047, 0x100, offset, 0x1000 + offset, bytes.fromhex("ff56fe"),
        )
        assert target.complete_for(domain)
        project.loader.memory.store(0x1049, b"\xfc")
        assert not target.complete_for(domain)
        assert not isinstance(prove_scoped_near_memory_target_8616(domain), ScopedNearMemoryTarget8616)


def test_unknown_callback_destination_does_not_inherit_previous_call_ip():
    """A known direct target followed by an unknown indirect load cannot seed the next IP."""
    from inertia.ir.real16_invocation_domain import (
        DeclaredFunctionEntryLink8616,
        prove_real16_declared_function_entry_domain_8616,
    )

    caller = bytes.fromhex("b83412 e80a00 8b1e0080 ff17 c3")
    project, boot, artifact, boundary, resolver, admission = _forward_world(caller_bytes=caller)
    with native_import_request_8616():
        records = owner.collect_entry_domain_call_preservations_8616(
            project, artifact, boundary, direct_target_resolver=resolver, selected_callsites={0x1043},
        )
        assert len(records) == 1 and records[0].failure is None
        domain = prove_real16_declared_function_entry_domain_8616(
            project, DeclaredFunctionEntryLink8616(admission, artifact, boundary), 0x104a,
            boot=boot, boot_recompute=_recompute, entry_call_preservations=records,
        )
        assert domain.complete, (domain.failure, domain.refusal_site)
        assert "ip" not in dict(domain.callsite_call_state)


# mov di, 0070h; call di; call di; ret — both callbacks reach the leaf at
# 0x1070 through the CS-relative near pointer in DI.
_REGISTER_HELPER = bytes.fromhex("bf7000 ffd7 ffd7 c3")


def test_nested_register_calls_close_through_the_verified_return() -> None:
    """A callee that calls through a register is bound by its replay through RET.

    The entry-scope closure keeps both ``call di`` rows as conditional
    sites, so a caller census cannot cross the call. The ordinary collector,
    with no supplied return witness, must bind the record to the replay
    through the callee's own RET.
    """
    from inertia.ir.real16_invocation_domain import (
        DeclaredFunctionEntryLink8616,
        Real16InvocationFailure8616,
        Real16InvocationRefusalSite8616,
        prove_real16_declared_function_entry_domain_8616,
    )
    from inertia.ir.scoped_return_reachability import ScopedNativeReturnView8616

    project, boot, artifact, boundary, resolver, admission = _forward_world(helper_bytes=_REGISTER_HELPER)
    link = DeclaredFunctionEntryLink8616(admission, artifact, boundary)
    with native_import_request_8616():
        record, = owner.collect_entry_domain_call_preservations_8616(
            project, artifact, boundary, direct_target_resolver=resolver, selected_callsites={0x1043},
        )
        assert record.failure is None
        callee = record.callee
        assert callee is not None
        assert type(callee.coverage.scoped_view) is ScopedNativeReturnView8616
        terminal = callee.state.invocation_scope
        assert terminal is not None and terminal.callsite_addr == 0x1057
        assert record.complete_for(record.required_scope)
        following = prove_real16_declared_function_entry_domain_8616(
            project, link, 0x1046, boot=boot, boot_recompute=_recompute, entry_call_preservations=(record,),
        )
        assert following.complete, (following.failure, following.refusal_site)
        bare = prove_real16_declared_function_entry_domain_8616(
            project, link, 0x1046, boot=boot, boot_recompute=_recompute,
        )
        assert bare.failure is Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
        assert bare.refusal_site == Real16InvocationRefusalSite8616(0x1040, 0x1040, 0x1043)


@pytest.mark.parametrize("stale_byte", [0x1058, 0x1076], ids=["callback", "leaf"])
def test_nested_memory_word_calls_close_through_the_verified_return(stale_byte: int) -> None:
    """Bind both BP-relative callbacks and replay the changing argument through RET."""
    from inertia.ir.real16_invocation_domain import (
        DeclaredFunctionEntryLink8616,
        prove_real16_declared_function_entry_domain_8616,
    )

    caller = bytes.fromhex("b80500 50 b87000 50 e80500 e82200 c3")
    helper = bytes.fromhex("55 89e5 ff7606 ff5604 83c402 894606 ff7606 ff5604 83c402 5d c3")
    leaf = bytes.fromhex("55 89e5 8b4604 40 5d c3")
    project, boot, artifact, boundary, resolver, admission = _forward_world(
        caller_bytes=caller, helper_bytes=helper, leaf_bytes=leaf,
    )
    with native_import_request_8616():
        record, = owner.collect_entry_domain_call_preservations_8616(
            project, artifact, boundary, direct_target_resolver=resolver, selected_callsites={0x1048},
        )
        assert record.failure is None
        assert record.callsite_addr == 0x1048
        assert record.complete_for(record.required_scope)
        callee = record.callee
        assert callee is not None
        terminal = callee.state.invocation_scope
        assert terminal is not None and terminal.callsite_addr == 0x1069
        following = prove_real16_declared_function_entry_domain_8616(
            project, DeclaredFunctionEntryLink8616(admission, artifact, boundary), 0x104B,
            boot=boot, boot_recompute=_recompute, entry_call_preservations=(record,),
        )
        assert following.complete, (following.failure, following.refusal_site)
        assert dict(following.callsite_call_state)["ax"] == 7

        from inertia.semantics.scoped_near_memory_target import ScopedNearMemoryTarget8616

        callbacks = {proof.callsite_addr: proof for proof in callee.state.call_preservations}
        assert set(callbacks) == {0x1056, 0x1062}
        for site, argument in ((0x1056, 5), (0x1062, 6)):
            target = callbacks[site].indirect_target
            assert isinstance(target, ScopedNearMemoryTarget8616)
            scope = target.scope
            assert target.complete_for(scope)
            assert (target.callsite_addr, target.selector, target.offset, target.target_addr, target.encoded) == (
                site, 0x100, 0x70, 0x1070, bytes.fromhex("ff5604"),
            )
            assert scope.callsite_memory is not None
            lanes = dict(scope.callsite_call_state)
            address = (lanes["ss"] << 4) + ((lanes["sp"] + 2) & 0xffff)
            memory = dict(scope.callsite_memory.known)
            assert (memory[address], memory[address + 1]) == (argument, 0)

        project.loader.memory.store(stale_byte, b"\x90")
        assert not record.complete_for(record.required_scope)


def _assert_probe_census_integrity(proof: object) -> None:
    """A repeated site, a missing boundary or a partial retention cannot prove a callback."""
    from inertia.ir.real16_nested_return import probe_dependencies_current_8616
    from inertia.ir.segment_call_preservation import SegmentCallPreservationResult8616

    assert isinstance(proof, SegmentCallPreservationResult8616)
    assert proof.indirect_target is not None
    selector = proof.indirect_target.selector
    closure = proof.callee
    assert closure.callsite_addrs == (0x1076,)
    assert probe_dependencies_current_8616(closure, selector)
    duplicate = replace(closure, callsite_addrs=(0x1076, 0x1076))
    assert not probe_dependencies_current_8616(duplicate, selector)
    unbound = replace(closure, coverage=replace(closure.coverage, boundary=None))
    assert not probe_dependencies_current_8616(unbound, selector)
    partial = replace(closure.state, probe_call_retentions={0x1076: frozenset({"cs"})})
    assert not probe_dependencies_current_8616(replace(closure, state=partial), selector)


def test_scoped_nested_callback_return_sp_includes_zero_allocation_probes() -> None:
    """Bind return SP to the two indirect callees and their actual probe bytes."""
    from inertia.alias.scoped_callee_stack_pointer import prove_scoped_callee_stack_pointer_8616

    caller = bytes.fromhex("b80500 50 b87000 50 e80500 83c404 c3")
    helper = bytes.fromhex("55 89e5 b80000 e8afff ff7606 ff5604 83c402 ff7606 ff5604 83c402 89ec5dc3")
    leaf = bytes.fromhex("55 89e5 b80000 e88fff 8b4604 89ec5dc3")
    probe = bytes.fromhex("59 8bdc 2bd8 720a 3b1e c202 7204 8be3 ffe1 ebfe 909090")
    project, _boot, artifact, boundary, resolver, _admission = _forward_world(
        caller_bytes=caller, helper_bytes=helper, leaf_bytes=leaf, probe_bytes=probe,
    )
    with native_import_request_8616():
        record, = owner.collect_entry_domain_call_preservations_8616(
            project, artifact, boundary, direct_target_resolver=resolver, selected_callsites={0x1048},
        )
        assert record.failure is None
        callee = record.callee
        assert callee is not None
        scope = callee.state.invocation_scope
        assert scope is not None
        proofs = callee.state.call_preservations
        assert {proof.callsite_addr for proof in proofs} == {0x105C, 0x1065}
        _assert_probe_census_integrity(proofs[0])

        result = prove_scoped_callee_stack_pointer_8616(callee.coverage, scope, proofs)
        assert result.return_sp_delta_for(scope) == 2, result.failure
        incomplete = prove_scoped_callee_stack_pointer_8616(callee.coverage, scope, proofs[:-1])
        assert incomplete.return_sp_delta_for(scope) is None

        assert record.complete_for(record.required_scope)
        # Revoke the caller edge, the leaf edge, and the common helper independently.
        image = project.loader.memory
        for address in (0x1057, 0x1077, 0x1008):
            original = image.load(address, 1)
            image.store(address, bytes([original[0] ^ 1]))
            assert result.return_sp_delta_for(scope) is None, hex(address)
            assert not record.complete_for(record.required_scope), hex(address)
            image.store(address, original)
            assert result.return_sp_delta_for(scope) == 2, hex(address)


@pytest.mark.parametrize("caller, stop", [
    (bytes.fromhex("b83412 e80a00 e80700 c3"), 0x1046),
    (bytes.fromhex("b83412 e80a00 e80700 e80400 c3"), 0x1049),
])
def test_declared_caller_premise_retries_call_boundary_with_prefix_records(caller, stop) -> None:
    """A declared caller's later stop consumes the verified returns of its earlier calls."""
    from inertia.ir.real16_invocation_domain import Real16InvocationKind8616

    project, _boot, _artifact, _boundary, _resolver, _admission = _forward_world(
        helper_bytes=_REGISTER_HELPER, caller_bytes=caller,
    )
    source = owner._invocation_premise_source_8616(project)
    assert source is not None
    # One declared-entry request: the record-free refusal of the first
    # attempt stays enrolled beside the retried proof.
    with native_import_request_8616(), declared_entry_dependency_traversal_scope_8616():
        premise = owner._registered_invocation_premise_8616(
            project, 0x1040, stop, source, owner._PremiseResolution8616(),
        )
    assert premise is not None and premise.complete, (
        None if premise is None else (premise.failure, premise.refusal_site),
    )
    assert premise.kind is Real16InvocationKind8616.DECLARED_FUNCTION_ENTRY
    assert dict(premise.callsite_call_state)["di"] == 0x70


def test_declared_caller_premise_keeps_refusal_when_a_prefix_return_is_unproven() -> None:
    """An unknown register target leaves the earlier call row refused; nothing is assumed."""
    # mov di, [0080h]; call di; ret — the word at CS:0080h is unknown in this world.
    project, _boot, _artifact, _boundary, _resolver, _admission = _forward_world(
        helper_bytes=bytes.fromhex("8b3e0080 ffd7 c3"),
    )
    source = owner._invocation_premise_source_8616(project)
    assert source is not None
    with native_import_request_8616():
        premise = owner._registered_invocation_premise_8616(
            project, 0x1040, 0x1046, source, owner._PremiseResolution8616(),
        )
    assert premise is None


# test ax,ax; je +3; pop cx; jmp cx; ret — a nonzero AX returns through the
# popped near frame, zero returns directly.
_TWO_OUTCOME_HELPER = bytes.fromhex("85c0 7403 59ffe1 c3")


def test_same_conditional_callee_under_two_outcomes_binds_in_one_census() -> None:
    """A caller census crossing one conditional callee twice keeps both live scopes.

    The byte census of a callee runs once per function, but the detached
    native rows a census context keeps are those of the first call's scoped
    selection. The second call, under the other branch outcome, must still
    bind the rows that outcome executes instead of meeting an unbound block.
    """
    from inertia.ir.real16_invocation_domain import (
        DeclaredFunctionEntryLink8616,
        Real16InvocationFailure8616,
        Real16InvocationRefusalSite8616,
        prove_real16_declared_function_entry_domain_8616,
    )

    # mov ax,1; call helper; xor ax,ax; call helper; ret
    caller = bytes.fromhex("b80100 e80a00 33c0 e80500 c3")
    project, boot, artifact, boundary, _resolver, admission = _forward_world(
        helper_bytes=_TWO_OUTCOME_HELPER, caller_bytes=caller,
    )
    records = _collect((project, boot, artifact, boundary, _resolver, admission))
    assert len(records) == 2, [record.failure for record in records]
    assert all(record.failure is None for record in records), [record.failure for record in records]
    link = DeclaredFunctionEntryLink8616(admission, artifact, boundary)
    with native_import_request_8616():
        following = prove_real16_declared_function_entry_domain_8616(
            project, link, 0x104b, boot=boot, boot_recompute=_recompute,
            entry_call_preservations=tuple(records),
        )
        assert following.complete, (following.failure, following.refusal_site)
        bare = prove_real16_declared_function_entry_domain_8616(
            project, link, 0x104b, boot=boot, boot_recompute=_recompute,
        )
    assert bare.failure is Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    assert bare.refusal_site == Real16InvocationRefusalSite8616(0x1040, 0x1040, 0x1043)
    source = owner._invocation_premise_source_8616(project)
    assert source is not None
    with native_import_request_8616(), declared_entry_dependency_traversal_scope_8616():
        premise = owner._registered_invocation_premise_8616(
            project, 0x1040, 0x104b, source, owner._PremiseResolution8616(),
        )
    assert premise is not None and premise.complete, (premise.failure, premise.refusal_site)


def test_refused_caller_stop_reads_the_enrolled_row_without_deriving() -> None:
    """A refused caller stop is reported from its enrolled row, not by a second census.

    The lookup is charged one ledger unit per block of the caller and
    names the CALL row the refused replay refused at.
    """
    from inertia.ir import real16_invocation_domain as domain
    from inertia.ir.real16_invocation_domain import (
        Real16InvocationFailure8616,
        Real16InvocationRefusalSite8616,
        prove_fresh_real16_declared_function_entry_domain_8616,
    )

    project, boot, artifact, boundary, _resolver, admission = _forward_world(helper_bytes=_REGISTER_HELPER)
    link = domain.DeclaredFunctionEntryLink8616(admission, artifact, boundary)
    with native_import_request_8616(), declared_entry_dependency_traversal_scope_8616() as traversal:
        refused = prove_fresh_real16_declared_function_entry_domain_8616(
            project, link, 0x1046, boot=boot, boot_recompute=_recompute,
        )
        assert refused is None
        before = traversal.census_work_units
        failure, site = owner._refused_caller_stop_8616(
            project, link, 0x1046, (), owner._invocation_premise_source_8616(project),
        )
        assert failure is Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
        assert site == Real16InvocationRefusalSite8616(0x1040, 0x1040, 0x1043)
        assert traversal.census_work_units - before <= len(artifact.blocks)


@pytest.mark.parametrize("caller, stop, records", [
    (bytes.fromhex("b83412 e80a00 e80700 c3"), 0x1046, 1),
    (bytes.fromhex("b83412 e80a00 e80700 e80400 c3"), 0x1049, 2),
])
def test_declared_caller_retry_replays_once_per_record(caller, stop, records) -> None:
    """The retry route replays the caller once per collected record, never to relearn a refusal.

    A fresh replay that refused at one of its own CALL rows enrolled that
    row for the same root and record pool; the route reads the enrolled
    refusal. Frame events reach the derivation counter only with the domain
    module served from source.
    """
    import sys

    from inertia.ir import real16_invocation_domain as domain

    project, _boot, _artifact, _boundary, _resolver, _admission = _forward_world(
        helper_bytes=_REGISTER_HELPER, caller_bytes=caller,
    )
    source = owner._invocation_premise_source_8616(project)
    assert source is not None
    replays: list[int] = []

    def observe(code: object, offset: int) -> None:
        frame = sys._getframe(1)
        if frame.f_locals.get("callsite_addr") == stop:
            replays.append(offset)

    sys.monitoring.use_tool_id(5, "caller-retry")
    sys.monitoring.register_callback(5, sys.monitoring.events.PY_START, observe)
    sys.monitoring.set_local_events(
        5, domain._derive_invocation_domain_8616.__code__, sys.monitoring.events.PY_START,
    )
    try:
        with native_import_request_8616(), declared_entry_dependency_traversal_scope_8616():
            premise = owner._registered_invocation_premise_8616(
                project, 0x1040, stop, source, owner._PremiseResolution8616(),
            )
            assert premise is not None and premise.complete, (premise.failure, premise.refusal_site)
    finally:
        sys.monitoring.free_tool_id(5)
    # One record-free attempt and one replay per record derive the stop.
    assert len(replays) <= 1 + records
