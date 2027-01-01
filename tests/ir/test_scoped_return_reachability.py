"""Native guarded returns require full reachability, not only a backward cone."""
import time
from dataclasses import replace

import pytest

from inertia.frontend.x86_16.frontend_direct_callsite_index import build_boundary_direct_callsite_index_8616
from inertia.ir import entry_domain_call_preservation as entry
from inertia.ir.direct_evidence_deadline import direct_evidence_deadline_scope_8616
from inertia.ir.native_import_surface_cache import native_import_request_8616
from inertia.ir.scoped_return_reachability import prove_scoped_reachable_return_view_8616
from tests.ir.test_forward_declared_call_scope import _forward_world

pytestmark = pytest.mark.decompiler


def _scope(world):
    project, _boot, artifact, boundary, resolver, _admission = world
    index = build_boundary_direct_callsite_index_8616(boundary, direct_target_resolver=resolver)
    callsite = index.for_target(0x1050)[0]
    pairs = [(block, row) for block in artifact.blocks for row in block.instrs
             if row.op == 'CALL' and row.addr == callsite.callsite_addr]
    assert len(pairs) == 1
    block, instruction = pairs[0]
    _binding, _route, scope = entry._deferred_declared_raw_callee_scope_8616(
        project, artifact, boundary, block, instruction, callsite, 0x1050, (),
    )
    assert scope is not None
    return scope


@pytest.fixture
def guarded_view():
    world = _forward_world(guarded=True)
    project = world[0]
    with direct_evidence_deadline_scope_8616(project, time.monotonic() + 20), native_import_request_8616():
        scope = _scope(world)
        chain = scope.chain
        view = prove_scoped_reachable_return_view_8616(
            project, chain.callee_artifact, chain.callee_boundary, invocation_scope=scope,
        )
        assert view is not None
        yield project, scope, view


def test_dead_service_is_retained_in_raw_census(guarded_view):
    _project, scope, view = guarded_view
    projection = view.cfg_projection_for(scope)
    assert projection is not None
    raw = view.source_artifact
    service_blocks = {block.addr for block in raw.blocks if any(row.op == 'CALL' for row in block.instrs)}
    assert service_blocks and service_blocks <= projection.unreachable_block_addrs
    assert {block.addr for block in projection.blocks} == {block.addr for block in raw.blocks}
    assert not service_blocks.intersection(projection.successors)
    assert all(not projection.predecessors[addr] for addr in service_blocks)
    assert not view.complete


@pytest.mark.parametrize('mutation', ['ledger', 'edge', 'path', 'native', 'scope'])
def test_changed_reachability_authority_refuses(guarded_view, mutation):
    project, scope, view = guarded_view
    domain = view.reachability_domain
    assert domain is not None and domain.infeasible_edges
    if mutation == 'ledger':
        view = replace(view, materialized_count=view.materialized_count + 1)
    elif mutation == 'edge':
        view = replace(view, reachability_domain=replace(domain, infeasible_edges=()))
    elif mutation == 'path':
        view = replace(view, reachability_domain=replace(domain, path_block_addrs=(0x1050,)))
    elif mutation == 'native':
        # TEST AX,AX -> TEST DX,DX; DX is not a declared or derived constant.
        project.loader.memory.store(0x1051, bytes.fromhex('85d2'))
    else:
        scope = replace(scope, entry_segment=scope.entry_segment + 1)
    assert view.cfg_projection_for(scope) is None


@pytest.mark.parametrize('known_argument', [True, False])
def test_backward_return_cone_does_not_hide_reachable_or_unknown_service(known_argument):
    world = _forward_world(0, guarded=True, known_argument=known_argument)
    project = world[0]
    with direct_evidence_deadline_scope_8616(project, time.monotonic() + 20), native_import_request_8616():
        scope = _scope(world)
        chain = scope.chain
        view = prove_scoped_reachable_return_view_8616(
            project, chain.callee_artifact, chain.callee_boundary, invocation_scope=scope,
        )
        assert view is None


@pytest.mark.parametrize("padding,argument,accepted,live_jump", [
    (0, 1, True, False), (12, 1, True, False), (0, 0, False, False), (12, 0, False, False),
    (9, 1, True, True),
])
def test_native_return_with_conditional_selector_jump(argument, accepted, padding, live_jump, monkeypatch):
    """Live pending jumps need an exact selector proof; unreachable markers remain raw."""
    from inertia.ir.ir_boundary_cfg import consume_scoped_ir_boundary_projection_8616
    from inertia.ir.real16_invocation_domain import prove_real16_chained_invocation_domain_8616
    from inertia.ir.scoped_return_reachability import ScopedNativeReturnView8616

    code = bytes([0x85, 0xc0, 0x75, padding + 2]) + b"\x90" * padding + bytes([0xeb, 250 - padding, 0xc3])
    return_addr = 0x104f + len(code)
    if live_jump:
        code = bytes.fromhex("85c0740eeb01c3") + b"\x90" * padding + bytes.fromhex("ebf4c3")
        return_addr = 0x1056
    world = _forward_world(argument, helper_bytes=code)
    project = world[0]
    with native_import_request_8616():
        from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
        from inertia.ir.real16_invocation_domain import Real16CallChainLink8616, real16_native_census_import_8616
        from inertia.semantics.direct_near_call_target_binding import (
            _consume_direct_near_call_target_binding_from_decoded_8616,
        )

        _, _, caller, parent_boundary, resolver, _ = world
        index = build_boundary_direct_callsite_index_8616(parent_boundary, direct_target_resolver=resolver)
        decoded = index.for_target(0x1050)[0]
        block, row = next((b, i) for b in caller.blocks for i in b.instrs if i.op == "CALL")
        entry_scope = entry._caller_invocation_premise_8616(project, caller, parent_boundary, row.addr, ())
        assert entry_scope is not None
        binding = _consume_direct_near_call_target_binding_from_decoded_8616(
            project, block=block, instruction=row, decoded=decoded, invocation=entry_scope,
            consumer=lambda domain: domain.complete,
        )
        target = exact_function_range_boundary_8616(project, 0x1050, 0x1050 + len(code))
        raw = real16_native_census_import_8616(project, target)
        chain = Real16CallChainLink8616(entry_scope, index, decoded, caller, parent_boundary,
                                       entry_scope.callsite_call_state, raw, target, entry_binding=binding)
        terminal = prove_real16_chained_invocation_domain_8616(
            project, None, return_addr, boot=entry_scope.boot, boot_recompute=entry_scope.boot_recompute,
            chain=chain, declared_services=entry_scope.declared_services,
        )
        artifact = chain.callee_artifact
        boundary = chain.callee_boundary
        pending_block = 0x1057 if live_jump else 0x1054
        assert any(block.refusals for block in artifact.blocks if block.addr == pending_block) is bool(padding)
        view = ScopedNativeReturnView8616.from_return_domain(artifact, boundary, terminal)
        consumed = consume_scoped_ir_boundary_projection_8616(project, boundary, artifact, view, terminal)
        assert (consumed.coverage.failure is None) is accepted
        assert view.to_dict()["authenticated"] is accepted
        if accepted:
            if live_jump:
                jump, = consumed.projection.applied
                assert (jump.head, jump.target) == (0x1060, return_addr)
                assert not consumed.projection.pending[pending_block]
                assert replace(view, jump_sites=()).cfg_projection_for(terminal) is None
                assert replace(view, jump_sites=(entry_scope,)).cfg_projection_for(terminal) is None
                assert replace(view, jump_sites=view.jump_sites * 2).cfg_projection_for(terminal) is None
                assert consumed.projection.successors[pending_block] == (return_addr,)
            else:
                assert consumed.projection.unreachable_block_addrs == {0x1054}
                assert bool(consumed.projection.pending[0x1054]) is bool(padding)
            assert view.cfg_projection_for(entry_scope) is None
            closure, failure = entry._callee_closure_8616(
                project, decoded.target_addr, entry._CalleeResolution8616(resolver), terminal, decoded,
            )
            assert failure is None and closure is not None
            record, = entry.collect_entry_domain_call_preservations_8616(
                project, caller, parent_boundary, direct_target_resolver=resolver,
                selected_callsites={decoded.callsite_addr}, return_domain=terminal,
            )
            from inertia.ir.real16_invocation_domain import _callee_entry_capture_matches_8616, _PathState8616
            from inertia.ir.real16_path_memory8616 import restore_path_memory_8616

            captured = _PathState8616(dict(entry_scope.callsite_call_state),
                                      restore_path_memory_8616(entry_scope.callsite_memory),
                                      entry_scope.callsite_direction)
            assert _callee_entry_capture_matches_8616(captured, entry_scope)
            assert not _callee_entry_capture_matches_8616(replace(captured, direction=not captured.direction), entry_scope)
            assert not _callee_entry_capture_matches_8616(replace(captured, registers={}), entry_scope)
            assert not _callee_entry_capture_matches_8616(captured, replace(entry_scope, callsite_memory=None))
            assert record.complete_for(entry_scope)
            assert not record.complete
            other = index.for_target(0x1050)[1]
            following = entry._caller_invocation_premise_8616(
                project, caller, parent_boundary, other.callsite_addr, (record,),
            )
            assert following is not None and following.complete
            assert entry._return_call_evidence_8616(
                project, caller, parent_boundary, other, terminal, entry._CalleeResolution8616(resolver),
            ) is None
            _check_leaf_return_projection(project, terminal, closure, monkeypatch)


@pytest.mark.parametrize("repeat", (False, True))
def test_device_service_segments_require_the_current_return_census(repeat):
    """Authenticate the AH=44h segment lanes against current code, scope and launch."""
    from inertia.frontend.real16_device_info_response8616 import DeviceInfoPolicy, DeviceInformation
    from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
    from inertia.ir.real16_invocation_domain import (
        Real16CallChainLink8616,
        prove_real16_chained_invocation_domain_8616,
        real16_native_census_import_8616,
    )
    from inertia.ir.scoped_return_reachability import (
        ScopedNativeReturnView8616,
        authenticated_return_call_segments_8616,
    )
    from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616
    from inertia.semantics.direct_near_call_target_binding import (
        _consume_direct_near_call_target_binding_from_decoded_8616,
    )
    from tests.ir import test_x86_16_declared_resize_boundary as native
    from tools.dosunit.runtime.real16_declared_invocation8616 import declared_int21_device_info_service_8616

    handles = range(5) if repeat else (0,)
    env = replace(native._environment(), device_info_policy=DeviceInfoPolicy(tuple(
        DeviceInformation(handle, 0x8002 + handle) for handle in handles
    )))
    caller = bytes.fromhex("e80400 e80100 c3")
    if repeat:
        callee = bytes.fromhex("bb0400 85db 7502 ebfe 80a7c200bf b80044 cd21 4b 79f3 c3")
        interrupt_offset = 17
    else:
        callee = bytes.fromhex("b80044 bb0000 cd21 85c0 7502 ebfe c3")
        interrupt_offset = 6
    boot = native._boot(caller + callee, env)
    project, root, coverage = native._world(boot, len(caller))
    head = native.MODULE_BASE + len(caller)
    service = declared_int21_device_info_service_8616(env, caller_addr=head, callsite_addr=head + interrupt_offset)
    with native_import_request_8616():
        parent = native._resize_premise(project, coverage, native.MODULE_BASE, boot, (service,))
        index = build_boundary_direct_callsite_index_8616(
            coverage.boundary, direct_target_resolver=lambda insn: resolve_direct_call_target_from_instruction_8616(project, insn),
        )
        row, following = index.for_target(head)
        block, call = next((b, i) for b in root.blocks for i in b.instrs if i.op == "CALL")
        binding = _consume_direct_near_call_target_binding_from_decoded_8616(
            project, block=block, instruction=call, decoded=row, invocation=parent, consumer=lambda d: d.complete,
        )
        boundary = exact_function_range_boundary_8616(project, head, head + len(callee))
        assert boundary is not None
        raw = real16_native_census_import_8616(project, boundary)
        assert raw is not None
        chain = Real16CallChainLink8616(parent, index, row, root, coverage.boundary, parent.callsite_call_state,
                                        raw, boundary, entry_binding=binding)
        scope = prove_real16_chained_invocation_domain_8616(
            project, None, head + len(callee) - 1, boot=boot, boot_recompute=native._recompute,
            declared_services=(service,), chain=chain,
        )
        assert scope.complete, scope.failure
        from inertia.ir.real16_boot_return import _return_suffix
        assert _return_suffix(raw, head + len(callee) - 1) == ()
        view = ScopedNativeReturnView8616.from_return_domain(raw, boundary, scope)
        assert view.cfg_projection_for(scope) is not None
        expected = {head + interrupt_offset: frozenset({"cs", "ds", "es", "ss", "fs", "gs"})}
        assert authenticated_return_call_segments_8616(raw, scope, view) == expected
        assert authenticated_return_call_segments_8616(root, scope, view) == {}
        assert authenticated_return_call_segments_8616(raw, parent, view) == {}
        stale = replace(scope, declared_services=())
        assert authenticated_return_call_segments_8616(raw, stale, replace(view, invocation_scope=stale)) == {}
        if repeat:
            from inertia.ir.real16_invocation_domain import prove_real16_invocation_domain_8616

            record, = entry.collect_entry_domain_call_preservations_8616(
                project, root, coverage.boundary,
                direct_target_resolver=lambda insn: resolve_direct_call_target_from_instruction_8616(project, insn),
                selected_callsites={row.callsite_addr}, return_domain=scope,
            )
            assert record.complete_for(parent), record.failure
            from inertia.ir.real16_boot_return import _returns_recheckable

            assert _returns_recheckable((record,))
            closure = record.callee
            assert closure is not None
            missing = replace(scope, service_consumptions=())
            changed_state = replace(closure.state, invocation_scope=missing)
            changed = replace(record, callee=replace(closure, state=changed_state))
            assert not _returns_recheckable((changed,))
            entry.install_real16_invocation_source_8616(
                project, entry.Real16InvocationSource8616(
                    boot, native._recompute, index, declared_services=(service,),
                ),
            )
            automatic, = entry.collect_entry_domain_call_preservations_8616(
                project, root, coverage.boundary,
                direct_target_resolver=lambda insn: resolve_direct_call_target_from_instruction_8616(project, insn),
                selected_callsites={row.callsite_addr},
            )
            assert automatic.complete_for(parent), automatic.failure
            next_call = prove_real16_invocation_domain_8616(
                project, coverage, following.callsite_addr, boot=boot, boot_recompute=native._recompute,
                declared_services=(service,), entry_call_preservations=(automatic,),
            )
            assert next_call.complete, next_call.failure
            assert dict(next_call.callsite_call_state)["bx"] == 0xffff
            assert next_call.callsite_memory is not None
            first = native.PSP_SEGMENT * 16 + 0xc2
            assert set(range(first, first + 5)) <= dict(next_call.callsite_memory.known).keys()
            assert [receipt.handle for receipt in next_call.service_consumptions] == [4, 3, 2, 1, 0]


def _assert_leaf_return_projection(mutation, leaf, inner, child):
    """Check the complete and pruned native projections at the validated leaf return."""
    from inertia.ir import real16_invocation_domain as domain

    if mutation == "live_join":
        assert leaf.infeasible_edges == ((0x1070, 0x1076),)
        assert set(leaf.path_block_addrs) == {0x1070, 0x1074, 0x1076}
        from inertia.ir.ir_boundary_cfg import (
            IRBoundaryCoverageFailure8616,
            _scoped_projection_census_failure_8616,
        )

        coverage = child.callee.coverage
        projection = coverage.scoped_view.cfg_projection_for(leaf)
        assert domain._projected_callee_return_rows_8616(child.callee, replace(projection, scope=inner)) is None
        for wrong_edges in (frozenset(), frozenset({(0x1070, 0x1074)})):
            refusal = _scoped_projection_census_failure_8616(
                coverage.boundary, coverage.artifact, projection, wrong_edges,
            )
            assert refusal is IRBoundaryCoverageFailure8616.SCOPED_CFG_MISMATCH
    if mutation == "straight_leaf":
        assert not leaf.infeasible_edges
        assert child.callee.coverage.scoped_view.invocation_scope is leaf


@pytest.mark.parametrize(("mutation", "leaf_code"), (
    (None, "85c0 7502 ebfe c3"),
    ("ax", "85c0 7502 ebfe c3"),
    ("scope", "85c0 7502 ebfe c3"),
    ("straight_leaf", "90 90 90 90 90 90 c3"),
    ("live_join", "85c0 7402 90 90 c3"),
    ("store_leaf", "c60600025a 90 c3"),
    ("store_parent_code", "2e c60646005a c3"),
    ("store_same_code_byte", "2e c6064600e8 c3"),
))
def test_nested_near_return_reaches_the_next_outer_call(mutation, leaf_code, monkeypatch):
    """A three-function DOS call chain replays the leaf under the exact middle entry."""
    from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
    from inertia.ir import real16_invocation_domain as domain
    from inertia.semantics.direct_near_call_target_binding import (
        _consume_direct_near_call_target_binding_from_decoded_8616,
    )

    middle = bytes.fromhex("85c0 7502 ebfe e81700 c3")
    leaf_bytes = bytes.fromhex(leaf_code)
    project, boot, root, boundary, resolver, _ = _forward_world(helper_bytes=middle, leaf_bytes=leaf_bytes)

    def descend(body, bounds, target, size, parent, query):
        index = build_boundary_direct_callsite_index_8616(bounds, direct_target_resolver=resolver)
        decoded = next(row for row in index.for_target(target) if row.callsite_addr == parent.callsite_addr)
        block, instruction = next((b, i) for b in body.blocks for i in b.instrs
                                  if i.op == "CALL" and i.addr == decoded.callsite_addr)
        binding = _consume_direct_near_call_target_binding_from_decoded_8616(
            project, block=block, instruction=instruction, decoded=decoded, invocation=parent,
            consumer=lambda d: d.complete,
        )
        target_boundary = exact_function_range_boundary_8616(project, target, target + size)
        raw = domain.real16_native_census_import_8616(project, target_boundary)
        chain = domain.Real16CallChainLink8616(parent, index, decoded, body, bounds, parent.callsite_call_state,
                                               raw, target_boundary, entry_binding=binding)
        point = domain.prove_real16_chained_invocation_domain_8616(
            project, None, query, chain=chain, boot=boot, boot_recompute=parent.boot_recompute,
        )
        assert point.complete, point.failure
        return point, raw, target_boundary

    with native_import_request_8616():
        parent = entry._caller_invocation_premise_8616(project, root, boundary, 0x1043, ())
        inner, raw, bounds = descend(root, boundary, 0x1050, len(middle), parent, 0x1056)
        leaf, _, _ = descend(raw, bounds, 0x1070, len(leaf_bytes), inner, 0x1076)
        child, = entry.collect_entry_domain_call_preservations_8616(
            project, raw, bounds, direct_target_resolver=resolver, selected_callsites={0x1056}, return_domain=leaf,
        )
        assert child.complete_for(inner), child.failure
        _assert_leaf_return_projection(mutation, leaf, inner, child)
        terminal = domain.prove_real16_chained_invocation_domain_8616(
            project, None, 0x1059, chain=inner.chain, boot=boot,
            boot_recompute=parent.boot_recompute, entry_call_preservations=(child,),
        )
        assert terminal.complete, terminal.failure
        outer, = entry.collect_entry_domain_call_preservations_8616(
            project, root, boundary, direct_target_resolver=resolver, selected_callsites={0x1043}, return_domain=terminal,
        )
        assert outer.complete_for(parent), outer.failure
        from inertia.ir import real16_nested_return as nested

        original = nested.cross_scoped_nested_call_8616
        visited = []

        def observe(ctx, scope, artifact, block, instruction, registers, memory, direction, returned_state=None):
            visited.append(instruction.addr)
            if mutation == "scope":
                scope = replace(scope)
            if mutation == "ax":
                registers = {**registers, "ax": registers["ax"] ^ 1}
            return original(ctx, scope, artifact, block, instruction, registers, memory, direction, returned_state)

        from inertia.ir.scoped_return_reachability import ScopedNativeReturnView8616

        original_rows = domain._projected_callee_return_rows_8616

        def capture_projected_rows(callee, projection=None):
            if type(callee.coverage.scoped_view) is ScopedNativeReturnView8616:
                assert projection is not None, "native return projection was discarded"
                assert projection.source_artifact is callee.coverage.artifact
            return original_rows(callee, projection)

        monkeypatch.setattr(domain, "_projected_callee_return_rows_8616", capture_projected_rows)
        monkeypatch.setattr(nested, "cross_scoped_nested_call_8616", observe)
        following = entry._caller_invocation_premise_8616(project, root, boundary, 0x1046, (outer,))
        if mutation in ("store_parent_code", "store_same_code_byte"):
            assert following is None
            refused = domain.prove_real16_declared_function_entry_domain_8616(
                project, parent.chain, 0x1046, boot=boot, boot_recompute=parent.boot_recompute,
                entry_call_preservations=(outer,),
            )
            assert refused.failure is domain.Real16InvocationFailure8616.CODE_WRITE_VIOLATION
            assert refused.refusal_site == domain.Real16InvocationRefusalSite8616(0x1070, 0x1070, 0x1070)
            return
        assert 0x1056 in visited
        if mutation in ("ax", "scope"):
            assert following is None
        else:
            assert following is not None and following.complete
            if mutation == "store_leaf":
                ds = dict(following.callsite_call_state)["ds"]
                assert dict(following.callsite_memory.known)[(ds << 4) + 0x0200] == 0x5A
                assert following.checked_store_count > 0


@pytest.mark.parametrize("destination", [0x1070, 0x1071])
@pytest.mark.parametrize("suffix", ["c3", "85c0 7502 9090 c3"])
def test_automatic_boot_return_binds_nested_target(destination, suffix):
    """Replay the caller, rejecting a redirected leaf that enters a non-returning loop."""
    from inertia.ir import real16_boot_return as boots
    from inertia.ir.real16_boot_return import _descend, prove_nested_boot_return_8616
    assert boots.owner is entry

    middle = bytes.fromhex("85c0 7502 ebfe e8") + (destination - 0x1059).to_bytes(2, "little") + bytes.fromhex(suffix)
    project, _, root, boundary, resolver, _ = _forward_world(
        helper_bytes=middle, leaf_bytes=bytes.fromhex("c3 ebfe"),
    )
    with native_import_request_8616():
        parent = entry._caller_invocation_premise_8616(project, root, boundary, 0x1043, ())
        assert parent is not None
        link = _descend(project, parent, root, boundary, resolver)
        assert link is not None
        result = prove_nested_boot_return_8616(project, link, resolver)
        if destination == 0x1071:
            assert result is None
        else:
            assert result is not None and result.complete
            assert result.callsite_addr == 0x1058 + len(bytes.fromhex(suffix))
            assert isinstance(result.entry_call_preservations, tuple)
            assert [row.callsite_addr for row in result.entry_call_preservations] == [0x1056]


@pytest.mark.parametrize(("argument", "expected"), [(0x1234, 1), (0, 2), (None, None)])
def test_nested_leaf_returns_require_one_live_exit(argument, expected):
    """Derive the selected byte from a complete branch proof and refuse an unknown condition."""
    from inertia.ir.real16_boot_return import _descend, _record, prove_nested_boot_return_8616

    project, _, root, boundary, resolver, _ = _forward_world(
        argument=argument or 0, known_argument=argument is not None,
        helper_bytes=bytes.fromhex("e81d00 c3"),
        leaf_bytes=bytes.fromhex("85c0 7406 c606000201 c3 c606000202 c3"),
    )
    with native_import_request_8616():
        parent = entry._caller_invocation_premise_8616(project, root, boundary, 0x1043, ())
        assert parent is not None
        link = _descend(project, parent, root, boundary, resolver)
        assert link is not None
        result = prove_nested_boot_return_8616(project, link, resolver)
        if expected is None:
            assert result is None or not result.complete
        else:
            assert result is not None and result.complete
            assert isinstance(result.entry_call_preservations, tuple)
            record, = result.entry_call_preservations
            terminal = record.callee.coverage.scoped_view.invocation_scope
            assert terminal.callsite_addr == (0x1079 if expected == 1 else 0x107F)
            outer = _record(project, link, result, resolver)
            assert outer is not None
            following = entry._caller_invocation_premise_8616(project, root, boundary, 0x1046, (outer,))
            assert following is not None and following.complete and following.callsite_memory is not None
            ds = dict(following.callsite_call_state)["ds"]
            assert isinstance(following.callsite_memory.known, tuple)
            known = dict(following.callsite_memory.known)
            assert known[(ds << 4) + 0x200] == expected


@pytest.mark.parametrize(("argument", "leaf", "proved"), [(0, "ebfe", True), (1, "ebfe", False), (1, "c3", True)])
def test_branch_local_boot_proof_only_when_needed(monkeypatch, argument, leaf, proved):
    """A skipped call needs no closure. A taken call still needs a returning leaf."""
    from inertia.ir import real16_boot_return as boots

    project, _, root, boundary, resolver, _ = _forward_world(
        argument=argument, helper_bytes=bytes.fromhex("85c0 7403 e81900 c3"), leaf_bytes=bytes.fromhex(leaf),
    )
    with native_import_request_8616():
        parent = entry._caller_invocation_premise_8616(project, root, boundary, 0x1043, ())
        assert parent is not None
        link = boots._descend(project, parent, root, boundary, resolver)
        assert link is not None
        attempts = []
        original = entry._callee_closure_8616

        def observe(project, address, *args, **kwargs):
            attempts.append(address)
            return original(project, address, *args, **kwargs)

        monkeypatch.setattr(entry, "_callee_closure_8616", observe)
        result = boots.prove_nested_boot_return_8616(project, link, resolver)
        assert (result is not None) is proved
        assert (0x1050 in attempts) == bool(argument)


def _check_leaf_return_projection(project, scope, closure, monkeypatch):
    """Share only within the sealed leaf check and reject a changed native RET."""
    from inertia.ir.scoped_return_reachability import ScopedNativeReturnView8616
    from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616

    view = closure.state.scoped_view
    assert type(view) is ScopedNativeReturnView8616
    assert not closure.state.call_preservations
    visits = []
    original = type(view).cfg_projection_for

    def observe(self, *args, **kwargs):
        visits.append(self)
        projection = original(self, *args, **kwargs)
        if len(visits) == 3:
            project.loader.memory.store(scope.callsite_addr, b"\x90")
        return projection

    monkeypatch.setattr(type(view), "cfg_projection_for", observe)
    with segment_call_dependency_traversal_scope_8616():
        for expected in (1, 2):
            assert closure.complete_for(scope)
            assert len(visits) == expected
        assert not closure.complete_for(scope)
        assert not closure.complete_for(scope)
