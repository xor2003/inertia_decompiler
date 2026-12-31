"""A declared entry closes its own CS-indexed switch table conditionally.

The switch body has no premise-free boundary: its table dispatch is an
indirect ``jmp`` whose targets are CS-relative words. A declared entry
supplies its own seed (registers, stack window and the observed table
bytes), so the pending terminal evaluates to one target under that premise.
The boundary stays conditional, the census re-evaluates the transfer, and
nothing is published as universal.
"""

import hashlib
from dataclasses import replace
from types import SimpleNamespace

import networkx as nx
import pytest
from angr import ailment
from angr.codenode import BlockNode

from inertia.cli.declared_entry_index import build_declared_entry_index_8616
from inertia.frontend.x86_16.clinic_entry_jump_transport import begin_clinic_entry_jump_conversion_8616
from inertia.frontend.x86_16.clinic_scoped_control import (
    prepare_clinic_scoped_partition_8616,
    transport_clinic_scoped_control_8616,
)
from inertia.frontend.x86_16.declared_function_entry import (
    DeclaredEntryMemory8616,
    DeclaredEntryReturn8616,
    DeclaredEntryReturnKind8616,
    admit_declared_function_entry_8616,
)
from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    build_boundary_direct_callsite_index_8616,
    registered_decoded_callsite_index_8616,
)
from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
from inertia.frontend.x86_16.frontend_instruction_reachability import ConditionalIndirectEdge8616
from inertia.ir import declared_entry_pipeline as pipeline
from inertia.ir import entry_domain_call_preservation as call_owner
from inertia.ir import real16_invocation_domain as census
from inertia.ir.declared_entry_boundary import (
    declared_conditional_boundary_8616,
    declared_entry_boundary_8616,
    declared_extent_surface_8616,
)
from inertia.ir.function_ir_registry import FunctionIRArtifactVerdict8616, registered_function_ir_artifact_8616
from inertia.ir.real16_boot_entry_link import RawBootEntrySurface8616, declared_entry_surface_pending_8616
from inertia.ir.scoped_indirect_target_view import ScopedIndirectTargetView8616, prove_scoped_indirect_target_view_8616
from inertia.ir.vex_import import (
    IRImportRefusalReason8616,
    raw_x86_16_import_bundle_for_artifact_8616,
)
from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616
from inertia.semantics.direct_near_call_target_binding import _consume_direct_near_call_target_binding_from_decoded_8616
from tests.frontend.test_x86_16_clinic_terminal_control import _clinic_stub, _convert
from tests.ir.test_declared_function_entry_domain import _recompute
from tests.ir.test_invocation_indirect_target import SWITCH, _switch_world

pytestmark = pytest.mark.decompiler

HEAD, TABLE, CODE_END = 0x130A, 0x1339, 0x130A + 47
DISPATCH_BLOCK, DISPATCH_INSTRUCTION = 0x1317, 0x1319


def _switch_entry(argument: int, *, table: bool = True, known_argument: bool = True):
    """Build the switch world and declare the switch's own entry."""
    project, boot, old, _caller, module, digest = _switch_world(argument, known_argument=known_argument)
    admission = _switch_admission(boot, old, module, digest, argument, table=table, known_argument=known_argument)
    return project, boot, admission


def _switch_admission(boot, old, module, digest, argument: int, *, table: bool = True, known_argument: bool = True):
    """Declare the switch's own entry as its CALLer left it, without caller effects."""
    frame = (0x1027).to_bytes(2, "little") + (argument.to_bytes(2, "little") if known_argument else b"")
    registers = (("ds", 0x100), ("sp", 0x7C), ("ss", 0x200))
    spec = replace(
        old.admission.spec, source_sha256=hashlib.sha256(boot.source).hexdigest(),
        relocated_sha256=hashlib.sha256(module).hexdigest(),
        native_sha256=hashlib.sha256(module[0x30A:0x339]).hexdigest(), environment_sha256=digest,
        entry_offset=0x30A, range_start=HEAD, range_end=CODE_END,
        registers=(("ax", argument), *registers) if known_argument else registers,
        memory=(DeclaredEntryMemory8616(0x207C, frame),
                *((DeclaredEntryMemory8616(TABLE, SWITCH[-8:]),) if table else ())),
        return_boundary=DeclaredEntryReturn8616(DeclaredEntryReturnKind8616.NEAR, 0x100, 0x1027),
    )
    admission = admit_declared_function_entry_8616(
        spec, source=boot.source, loaded_module=module, environment_sha256=digest,
    )
    assert admission.complete
    return admission


@pytest.mark.parametrize("argument,target", [(0, 0x131E), (1, 0x1323), (2, 0x1323), (3, 0x132A)])
def test_declared_entry_closes_its_own_conditional_indirect_boundary(argument: int, target: int) -> None:
    project, boot, admission = _switch_entry(argument)
    # The universal route stays refused: table targets are CS-relative words.
    assert exact_function_range_boundary_8616(project, HEAD, CODE_END) is None
    resolved = declared_entry_boundary_8616(project, admission, boot=boot, boot_recompute=_recompute)
    assert resolved is not None
    assert resolved.indirect_target is not None
    assert resolved.indirect_target.admission is admission
    assert resolved.indirect_target.target == target
    edge = ConditionalIndirectEdge8616(DISPATCH_BLOCK, DISPATCH_INSTRUCTION, target)
    assert resolved.boundary.conditional_edges == (edge,)
    assert (resolved.boundary.addr, resolved.boundary.size) == (HEAD, CODE_END - HEAD)


@pytest.mark.parametrize("mutation", ["missing_table", "unknown_argument", "native", "default"])
def test_unproved_table_target_never_supplies_a_boundary(mutation: str) -> None:
    argument = 4 if mutation == "default" else 2
    project, boot, admission = _switch_entry(
        argument, table=mutation != "missing_table", known_argument=mutation != "unknown_argument",
    )
    if mutation == "native":
        project.loader.memory.store(DISPATCH_INSTRUCTION, b"\x90")
    assert declared_entry_boundary_8616(project, admission, boot=boot, boot_recompute=_recompute) is None


def test_declared_census_reevaluates_the_conditional_transfer() -> None:
    project, boot, admission = _switch_entry(2)
    resolved = declared_entry_boundary_8616(project, admission, boot=boot, boot_recompute=_recompute)
    assert resolved is not None and resolved.indirect_target is not None
    artifact = census.real16_native_census_import_8616(project, resolved.boundary)
    assert artifact is not None
    dispatch = next(block for block in artifact.blocks if block.addr == DISPATCH_BLOCK)
    assert dispatch.successor_addrs == (0x1323,)
    assert [refusal.kind for refusal in dispatch.refusals] == [IRImportRefusalReason8616.INDIRECT_TERMINAL_PENDING]
    surface = RawBootEntrySurface8616(artifact, resolved.boundary)
    assert declared_entry_surface_pending_8616(surface)
    # A marker outside the retained conditional edge is not a pending gate.
    elsewhere = replace(artifact, blocks=(
        *(replace(block, refusals=(*block.refusals, dispatch.refusals[0])) if block.addr == 0x1337 else block
          for block in artifact.blocks),
    ))
    assert not declared_entry_surface_pending_8616(RawBootEntrySurface8616(elsewhere, resolved.boundary))
    link = census.DeclaredFunctionEntryLink8616(admission, artifact, resolved.boundary)
    domain = census.prove_real16_declared_function_entry_domain_8616(
        project, link, HEAD, boot=boot, boot_recompute=_recompute,
    )
    assert domain.complete, domain.failure
    bundle = raw_x86_16_import_bundle_for_artifact_8616(project, resolved.boundary, artifact)
    view = prove_scoped_indirect_target_view_8616(
        project, artifact, resolved.boundary, resolved.indirect_target, domain, bundle.terminal_evidence,
    )
    assert view.failure is None, view.to_dict()
    assert view.detail == "" and view.complete_for(domain)
    projection = view.cfg_projection_for(domain)
    assert projection is not None
    assert projection.successors[DISPATCH_BLOCK] == (0x1323,)
    assert not any(projection.pending.values())
    # A receipt that no longer matches the retained edge is a described refusal.
    forged = replace(resolved.indirect_target, target=0x132A)
    refused = prove_scoped_indirect_target_view_8616(
        project, artifact, resolved.boundary, forged, domain, bundle.terminal_evidence,
    )
    assert refused.failure is not None and refused.detail
    assert not refused.complete_for(domain)
    # A foreign scope or changed native bytes withdraw the projection.
    assert view.cfg_projection_for(replace(domain, project=object())) is None
    project.loader.memory.store(DISPATCH_INSTRUCTION, b"\x90")
    assert view.cfg_projection_for(domain) is None


def _installed_switch_entry(argument: int):
    """Admit and install the switch's declared entry over its conditional boundary."""
    project, boot, admission = _switch_entry(argument)
    resolved = declared_entry_boundary_8616(project, admission, boot=boot, boot_recompute=_recompute)
    assert resolved is not None and resolved.indirect_target is not None
    artifact = census.real16_native_census_import_8616(project, resolved.boundary)
    assert artifact is not None
    index = build_boundary_direct_callsite_index_8616(
        resolved.boundary,
        direct_target_resolver=lambda instruction: resolve_direct_call_target_from_instruction_8616(project, instruction),
    )
    call_owner.install_real16_invocation_source_8616(
        project, call_owner.Real16InvocationSource8616(
            boot, _recompute, index, function_entries=(admission,),
        ),
    )
    return project, admission, resolved


def test_declared_pipeline_proves_the_switch_head_through_its_indirect_view() -> None:
    project, _admission, _resolved = _installed_switch_entry(2)
    entry = pipeline.prepare_declared_entry_pipeline_8616(project, object(), HEAD)
    assert type(entry) is pipeline.DeclaredEntryPipeline8616
    assert type(entry.view) is ScopedIndirectTargetView8616
    assert entry.view.failure is None
    assert entry.view.invocation_scope is entry.scope
    projection = entry.view.cfg_projection_for(entry.scope)
    assert projection is not None
    assert projection.successors[DISPATCH_BLOCK] == (0x1323,)
    assert projection.call_targets == ()


@pytest.mark.parametrize("stale", [False, True])
def test_declared_switch_entry_binds_its_dispatch_terminal_in_private_clinic_control(stale) -> None:
    """The converted AIL dispatch block follows the conditional edge, not the table read."""
    project, _admission, _resolved = _installed_switch_entry(2)
    entry = pipeline.prepare_declared_entry_pipeline_8616(project, object(), HEAD)
    assert type(entry) is pipeline.DeclaredEntryPipeline8616
    boundary = entry.view.boundary
    graph = nx.DiGraph()
    nodes = {block.addr: BlockNode(block.addr, block.size) for block in boundary.blocks}
    graph.add_nodes_from(nodes.values())
    clinic = _clinic_stub(project)
    clinic.function = SimpleNamespace(addr=boundary.addr, graph=graph)
    clinic._func_graph = graph
    clinic._blocks_by_addr_and_size = {}
    prepare_clinic_scoped_partition_8616(clinic, entry)
    begin_clinic_entry_jump_conversion_8616(clinic)
    for native in clinic._func_graph.nodes:
        block = project.factory.block(native.addr, size=native.size)
        clinic._blocks_by_addr_and_size[(block.addr, block.size)] = _convert(clinic, block)
    if stale:
        from inertia.pipeline.errors import PipelineHardError

        project.loader.memory.store(0x131F, b"\x0b")
        with pytest.raises(PipelineHardError):
            transport_clinic_scoped_control_8616(clinic, entry)
        assert not list(graph.edges)
        return
    transport_clinic_scoped_control_8616(clinic, entry)
    dispatch = clinic._blocks_by_addr_and_size[(DISPATCH_BLOCK, DISPATCH_INSTRUCTION - DISPATCH_BLOCK + 5)]
    assert isinstance(dispatch.statements[-1], ailment.Stmt.ConditionalJump)
    by_addr = {block.addr: block for block in clinic._blocks_by_addr_and_size.values()}
    for key, target in zip((0, 2, 4, 6), (0x131E, 0x1323, 0x1323, 0x132A), strict=True):
        current = dispatch
        for _ in range(4):
            jump = current.statements[-1]
            assert isinstance(jump, ailment.Stmt.ConditionalJump)
            assert jump.condition.op == "CmpEQ"
            reg, expected = jump.condition.operands
            assert (reg.reg_offset, reg.bits) == (project.arch.registers["bx"][0], 16)
            branch = jump.true_target if key == expected.value else jump.false_target
            current = by_addr[branch.value]
            if current.addr in (0x131E, 0x1323, 0x132A):
                break
        assert current.addr == target
    projected = entry.view.cfg_projection_for(entry.scope)
    assert projected.successors[DISPATCH_BLOCK] == (0x1323,)
    assert graph is not clinic._func_graph
    assert not list(graph.edges)


def _caller_route_switch_closure() -> tuple[object, object, object, object]:
    """Reach a declared switch callee from its caller: ``(project, caller scope, callee scope, closure)``."""
    project, boot, old, caller, module, digest = _switch_world(2)
    switch = _switch_admission(boot, old, module, digest, 2)
    caller_admission = admit_declared_function_entry_8616(
        replace(
            old.admission.spec, source_sha256=hashlib.sha256(boot.source).hexdigest(),
            relocated_sha256=hashlib.sha256(module).hexdigest(),
            native_sha256=hashlib.sha256(caller).hexdigest(), environment_sha256=digest,
            range_end=0x1020 + len(caller),
            registers=(("ds", 0x100), ("sp", 0x80), ("ss", 0x200)),
            memory=(DeclaredEntryMemory8616(0x2080, bytes.fromhex("7000")),
                    DeclaredEntryMemory8616(TABLE, SWITCH[-8:])),
        ),
        source=boot.source, loaded_module=module, environment_sha256=digest,
    )
    assert caller_admission.complete

    def resolver(instruction: object) -> object:
        return resolve_direct_call_target_from_instruction_8616(project, instruction)

    # The closure index closes the switch head under its own conditional edge.
    index, pending = build_declared_entry_index_8616(
        project, (caller_admission, switch), resolver, None, boot, _recompute,
    )
    assert pending == ()
    call_owner.install_real16_invocation_source_8616(
        project, call_owner.Real16InvocationSource8616(
            boot, _recompute, index, function_entries=(caller_admission, switch),
        ),
    )
    source = call_owner._invocation_premise_source_8616(project)
    caller_boundary = exact_function_range_boundary_8616(project, 0x1020, 0x1020 + len(caller))
    caller_artifact = census.real16_native_census_import_8616(project, caller_boundary)
    with pipeline.native_import_request_8616(), pipeline.segment_call_dependency_traversal_scope_8616():
        # The declared bounds stay authoritative: the callee's lookup returns
        # the conditional boundary its own seed closed, never a wider surface.
        boundary = call_owner._exact_boundary_for_8616(project, HEAD)
        assert boundary is not None and boundary.conditional_edges
        caller_scope = call_owner._declared_function_premise_8616(
            project, source, caller_admission, caller_artifact, caller_boundary, 0x1024,
        )
        assert caller_scope.complete, caller_scope.failure
        call_block = census._callsite_block_8616(caller_artifact, 0x1024)
        instruction = next(row for row in call_block.instrs if row.op == "CALL")
        decoded = index.for_target(HEAD)[0]
        binding = _consume_direct_near_call_target_binding_from_decoded_8616(
            project, block=call_block, instruction=instruction, decoded=decoded,
            invocation=caller_scope, consumer=lambda current: current.complete,
        )
        assert binding.complete
        route, callee_scope = call_owner._raw_callee_call_scope_8616(
            project, HEAD, decoded, caller_scope, binding,
        )
        # The transported call-row state re-discovers the same singleton.
        assert route is call_owner._RawCalleeRoute8616.SCOPED_BODY
        assert callee_scope is not None and callee_scope.complete, callee_scope.failure
        assert callee_scope.chain.callee_boundary is boundary
        closure, failure = call_owner._callee_closure_8616(
            project, HEAD, call_owner._CalleeResolution8616(resolver),
            invocation_scope=callee_scope, callsite=decoded,
        )
        assert closure is not None and failure is None
        assert closure.complete_for(callee_scope), closure.failure
    return project, caller_scope, callee_scope, closure


def test_caller_route_reaches_a_declared_switch_callees_conditional_bounds() -> None:
    """A caller-transported consumer gets the callee's declared bounds and re-derives the edge."""
    project, _caller_scope, _callee_scope, _closure = _caller_route_switch_closure()
    # The callee keeps its universal refusal: nothing was published for it.
    assert registered_function_ir_artifact_8616(project, HEAD).verdict is not FunctionIRArtifactVerdict8616.PROVEN


def test_caller_route_closure_proves_the_switch_callees_scoped_stack_effect() -> None:
    """The scoped body proof accepts the indirect-target view a caller route retains."""
    from inertia.alias.scoped_callee_stack_pointer import prove_scoped_callee_stack_pointer_8616

    _project, caller_scope, callee_scope, closure = _caller_route_switch_closure()

    body = prove_scoped_callee_stack_pointer_8616(closure.coverage, callee_scope)

    assert body.failure is None, (body.failure, body.detail)
    assert body.complete_for(callee_scope)
    # The callee's own declared-entry scope is a different provenance.
    assert not body.complete_for(caller_scope)


@pytest.mark.parametrize("argument,target", [(1, 0x1323), (3, 0x132A)])
def test_declared_extent_surface_names_the_extent_and_its_conditional_dispatch(argument: int, target: int) -> None:
    """The declared head exposes its exact block inventory and the proven dispatch target."""
    project, _admission, resolved = _installed_switch_entry(argument)

    surface = declared_extent_surface_8616(project, HEAD)

    assert surface is not None
    assert surface.function_addr == HEAD
    assert surface.extent == (HEAD, CODE_END) == (resolved.boundary.addr, resolved.boundary.addr + resolved.boundary.size)
    assert surface.extent[0] <= DISPATCH_BLOCK < surface.extent[1]
    assert surface.extent[0] <= target < surface.extent[1]
    assert surface.conditional_targets == {(DISPATCH_BLOCK, DISPATCH_INSTRUCTION): target}
    # A caller whose own extent has no conditional edge exposes no such surface.
    assert declared_extent_surface_8616(project, 0x1020) is None


def test_declared_extent_surface_needs_an_installed_premise() -> None:
    """Without the installed invocation source nothing is declared: no surface."""
    project, _boot, _admission = _switch_entry(1)

    assert declared_extent_surface_8616(project, HEAD) is None


def test_declared_conditional_boundary_is_the_retained_extent_edge() -> None:
    """The boundary of a declared switch head carries its proven dispatch edge."""
    project, _admission, resolved = _installed_switch_entry(1)

    boundary = declared_conditional_boundary_8616(project, HEAD)

    assert boundary is not None
    assert (boundary.addr, boundary.addr + boundary.size) == (HEAD, CODE_END)
    assert boundary.conditional_edges == resolved.boundary.conditional_edges
    # Premise-free extents and foreign functions are not declared conditional boundaries.
    assert declared_conditional_boundary_8616(project, 0x1020) is None


@pytest.mark.parametrize("control", ["valid", "embedded", "wrapped_call", "straddle", "changed_helper", "missing_table", "helper_overlay"])
def test_probe_before_declared_switch_requires_a_verified_return(control: str) -> None:
    """A real helper can precede a dispatch only under frame, byte and table evidence."""
    probe = bytes.fromhex("598bdc2bd8720a3b1eb60072048be3ffe1ebfe")
    if control == "changed_helper":
        probe = b"\x90" + probe[1:]
    # A backward call reaches the helper in the declared window, but
    # under another CS the same displacement can wrap the near IP.
    helper = 0x1100 if control == "wrapped_call" else 0x1344
    project, boot, old, _, module, digest = _switch_world(2, probe=probe, helper=helper)
    base = _switch_admission(boot, old, module, digest, 2, table=control != "missing_table")
    memory = base.spec.memory
    end = TABLE + 8 if control == "embedded" else CODE_END
    if control == "straddle":
        end = TABLE + 1
    if control == "helper_overlay":
        memory = (DeclaredEntryMemory8616(helper, b"\x90"), *memory)
    spec = replace(
        base.spec, entry_offset=0x304, range_start=0x1304, memory=memory,
        range_end=end, native_sha256=hashlib.sha256(module[0x304:end - 0x1000]).hexdigest(),
    )
    admission = admit_declared_function_entry_8616(
        spec, source=boot.source, loaded_module=module, environment_sha256=digest,
    )
    assert admission.complete
    from inertia.ir.declared_switch_dispatch import assess_declared_switch_8616

    family = assess_declared_switch_8616(
        project, admission, boot=boot, boot_recompute=_recompute, abstract_guard=True,
    )
    if control in ("valid", "embedded", "wrapped_call"):
        assert family.failure is None and family.observed_index is None
        assert family.targets == (0x131E, 0x1323, 0x1323, 0x132A)
    else:
        assert family.failure is not None and not family.targets
    result = declared_entry_boundary_8616(project, admission, boot=boot, boot_recompute=_recompute)
    assert registered_decoded_callsite_index_8616(project, spec.range_start) is None
    if control not in ("valid", "embedded", "wrapped_call"):
        assert result is None
        return
    assert result is not None and result.indirect_target is not None
    assert result.indirect_target.target == 0x1323
    assert dict(result.indirect_target.native_spans)[helper] == probe[:1]
    assert result.boundary.conditional_edges == (
        ConditionalIndirectEdge8616(DISPATCH_BLOCK, DISPATCH_INSTRUCTION, 0x1323),
    )
    artifact = census.real16_native_census_import_8616(project, result.boundary)
    assert artifact is not None
    link = census.DeclaredFunctionEntryLink8616(admission, artifact, result.boundary)
    domain = census.prove_real16_declared_function_entry_domain_8616(
        project, link, spec.range_start, boot=boot, boot_recompute=_recompute,
    )
    assert domain.complete, domain.failure
    bundle = raw_x86_16_import_bundle_for_artifact_8616(project, result.boundary, artifact)
    assert bundle is not None
    view = prove_scoped_indirect_target_view_8616(
        project, artifact, result.boundary, result.indirect_target, domain, bundle.terminal_evidence,
    )
    if control == "wrapped_call":
        assert not view.complete_for(domain)
        return
    assert view.complete_for(domain), view.failure
    project.loader.memory.store(helper, b"\x90")
    assert not view.complete_for(domain)


@pytest.mark.parametrize("case", ["complete", "partial", "changed", "absent"])
def test_switch_replays_all_indices_under_explicit_memory(case: str) -> None:
    """An unobserved arm must bind even if the selected entry would never read it."""
    from inertia.ir.declared_switch_dispatch import SwitchFailure8616, assess_declared_switch_8616

    project, boot, old, _, module, digest = _switch_world(0)
    base = _switch_admission(boot, old, module, digest, 0, table=False)
    data = SWITCH[-8:]
    if case == "partial":
        data = data[:-1]
    if case == "changed":
        data = data[:-2] + data[:2]
    memory = base.spec.memory
    if case != "absent":
        memory = (*memory, DeclaredEntryMemory8616(TABLE, data))
    admission = admit_declared_function_entry_8616(
        replace(base.spec, memory=memory), source=boot.source, loaded_module=module, environment_sha256=digest,
    )
    assert admission.complete
    result = assess_declared_switch_8616(project, admission, boot=boot, boot_recompute=_recompute)
    assert result.raw_fact_count == 4
    if case == "complete":
        assert result.failure is None and result.failure_count == 0
        assert result.targets == (0x131E, 0x1323, 0x1323, 0x132A)
        assert result.guard is not None and result.guard.default_addr == 0x1330
        assert result.normalized_fact_count == result.classified_fact_count == result.materialized_count == 4
    else:
        expected = SwitchFailure8616.TARGET_MISMATCH if case == "changed" else SwitchFailure8616.TARGET_UNKNOWN
        assert result.failure is expected and result.failure_count == 1
        assert result.failed_index == (0 if case == "absent" else 3)
        assert not result.targets and result.materialized_count == 0


@pytest.mark.parametrize("argument,known", [(4, True), (0, False), (3, True)])
def test_switch_dispatch_requires_a_proved_path_to_the_guard(argument: int, known: bool) -> None:
    """Neither the default path nor a missing argument proves dispatch reachability."""
    from inertia.ir.declared_switch_dispatch import SwitchFailure8616, assess_declared_switch_8616

    project, boot, admission = _switch_entry(argument, known_argument=known)
    result = assess_declared_switch_8616(project, admission, boot=boot, boot_recompute=_recompute)
    if known and argument == 3:
        assert result.failure is None and result.observed_index == 3
        assert result.targets[argument] == 0x132A
    else:
        assert result.failure is SwitchFailure8616.PREFIX
        assert result.materialized_count == 0 and not result.targets


def test_switch_dispatch_uses_memory_after_overlapping_frame_push() -> None:
    """PUSH BP aliases the last CS word even when the live argument is zero."""
    from inertia.ir.declared_switch_dispatch import SwitchFailure8616, assess_declared_switch_8616
    from inertia.ir.real16_invocation_domain import Real16InvocationFailure8616

    project, boot, old, _, module, digest = _switch_world(0)
    base = _switch_admission(boot, old, module, digest, 0)
    registers = (("ax", 0), ("bp", 0x31e), ("ds", 0x100), ("sp", 0x241), ("ss", 0x110))
    memory = (DeclaredEntryMemory8616(TABLE, SWITCH[-8:]), DeclaredEntryMemory8616(TABLE + 8, b"\x27\x10\x00\x00"))
    admission = admit_declared_function_entry_8616(
        replace(base.spec, memory=memory, registers=registers),
        source=boot.source, loaded_module=module, environment_sha256=digest,
    )
    assert admission.complete
    result = assess_declared_switch_8616(project, admission, boot=boot, boot_recompute=_recompute)
    assert result.failure is SwitchFailure8616.PREFIX
    assert result.transfer_failure is Real16InvocationFailure8616.CODE_WRITE_VIOLATION
    assert not result.targets


def _near_return_entry(argument: int, *, ip: int = 0x27, table: bool = True):
    """Save the actual CS-relative E8 continuation, never its linear address."""
    project, boot, old, _, module, digest = _switch_world(argument)
    spec = _switch_admission(boot, old, module, digest, argument, table=table).spec
    frame = ip.to_bytes(2, "little") + argument.to_bytes(2, "little")
    memory = (DeclaredEntryMemory8616(0x207C, frame), *spec.memory[1:])
    spec = replace(spec, memory=memory, return_boundary=replace(spec.return_boundary, offset=ip))
    admission = admit_declared_function_entry_8616(
        spec, source=boot.source, loaded_module=module, environment_sha256=digest,
    )
    assert admission.complete
    return project, boot, admission


@pytest.mark.parametrize("argument,expected", [(0, 10), (1, 21), (2, 22), (3, 6), (4, 0xffff)])
def test_declared_return_replay_checks_actual_frame(argument: int, expected: int) -> None:
    """Duplicate destinations, distinct AX values and the ordinary default all bind to one E8."""
    from inertia.ir.declared_return_replay import replay_declared_return_8616

    project, boot, admission = _near_return_entry(argument)
    replay = replay_declared_return_8616(project, admission, boot=boot, boot_recompute=_recompute)
    assert replay.failure is None
    assert (replay.callsite, replay.continuation, replay.return_site) == (0x1024, 0x1027, 0x1338)
    assert dict(replay.registers)["ax"] == expected
    assert dict(replay.registers)["sp"] == 0x7E
    assert "ip" not in dict(replay.registers)
    assert replay.raw_fact_count == replay.normalized_fact_count == replay.classified_fact_count
    assert replay.classified_fact_count == replay.materialized_count > 0


@pytest.mark.parametrize("case", ["linear_ip", "not_call", "unknown"])
def test_declared_return_replay_rejects_unbound_path(case: str) -> None:
    """A matching stack word alone cannot establish a near call to this head."""
    from inertia.ir.declared_return_replay import ReturnFailure8616, replay_declared_return_8616

    ip = {"linear_ip": 0x1027, "not_call": 0x28, "unknown": 0x27}[case]
    project, boot, admission = _near_return_entry(0, ip=ip, table=case != "unknown")
    replay = replay_declared_return_8616(project, admission, boot=boot, boot_recompute=_recompute)
    assert replay.failure is (ReturnFailure8616.PATH if case == "unknown" else ReturnFailure8616.FRAME)
    assert not replay.registers and replay.materialized_count == 0 and replay.failure_count == 1


def test_declared_return_replay_rejects_overwritten_return_word(monkeypatch) -> None:
    """The incoming E8 still matches, but a store destroys the continuation before RET."""
    import sys

    from inertia.ir.declared_return_replay import ReturnFailure8616, replay_declared_return_8616
    from tests.ir import test_invocation_indirect_target as world

    changed = SWITCH[:20] + bytes.fromhex("895602") + SWITCH[23:]  # mov [bp+2], dx
    monkeypatch.setattr(world, "SWITCH", changed)
    monkeypatch.setattr(sys.modules[__name__], "SWITCH", changed)
    project, boot, admission = _near_return_entry(0)
    replay = replay_declared_return_8616(project, admission, boot=boot, boot_recompute=_recompute)
    assert replay.failure is ReturnFailure8616.TRANSFER
    assert not replay.registers and replay.continuation is None


def _path_fixture(case):
    """One root and one callee with independently captured arguments."""
    project, boot, old, caller, module, digest = _switch_world(1, twice=case != "loop", loop=case == "loop")
    base = _switch_admission(boot, old, module, digest, 0)
    callee = admit_declared_function_entry_8616(
        replace(base.spec, range_end=TABLE + 8, native_sha256=hashlib.sha256(SWITCH).hexdigest()),
        source=boot.source, loaded_module=module, environment_sha256=digest,
    )
    assert callee.complete
    data = bytes(8) if case == "changed" else SWITCH[-8:]
    memory = (DeclaredEntryMemory8616(0x2080, bytes.fromhex("7000")),)
    if case != "missing":
        memory += (DeclaredEntryMemory8616(TABLE, data),)
    root = admit_declared_function_entry_8616(
        replace(old.admission.spec, source_sha256=hashlib.sha256(boot.source).hexdigest(),
                relocated_sha256=hashlib.sha256(module).hexdigest(), native_sha256=hashlib.sha256(caller).hexdigest(),
                environment_sha256=digest, range_end=0x1020 + len(caller), memory=memory,
                registers=(("ds", 0x100), ("sp", 0x80), ("ss", 0x200))),
        source=boot.source, loaded_module=module, environment_sha256=digest,
    )
    assert root.complete
    return project, boot, root, callee


@pytest.mark.parametrize("case", ["ok", "missing", "changed", "limited", "loop"])
def test_declared_call_path_carries_return_into_second_call(case: str) -> None:
    """Only caller state supplies arguments. A callee captured with zero must not reset them."""
    from inertia.ir.declared_call_path import CallPathFailure8616, replay_call_path_8616
    from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616

    project, boot, root, callee = _path_fixture(case)
    with segment_call_dependency_traversal_scope_8616(census_work_limit=1 if case == "limited" else None):
        result = replay_call_path_8616(project, root, (callee,), boot=boot, boot_recompute=_recompute)
    if case == "loop":
        assert result.failure is None
        assert [item.callsite for item in result.calls] == [0x1024] * 4
        assert [dict(item.registers)["ax"] for item in result.calls] == [10, 21, 22, 6]
        assert dict(result.root.registers)["si"] == 4
    elif case == "ok":
        assert result.failure is None
        assert [item.callsite for item in result.calls] == [0x1024, 0x1029]
        assert [dict(item.registers)["ax"] for item in result.calls] == [21, 16]
        assert dict(result.root.registers)["ax"] == 16
        assert result.materialized_count == result.classified_fact_count == 3
    else:
        assert result.failure is {"limited": CallPathFailure8616.RESOURCE, "changed": CallPathFailure8616.MEMORY,
                                  "missing": CallPathFailure8616.CALLEE}[case]
        assert result.root is None and not result.calls and result.materialized_count == 0


def test_reused_probe_checks_live_bytes_and_reexecutes_frame() -> None:
    """Reuse only the helper's native census across independently seeded dispatches."""
    from functools import partial

    from inertia.ir import invocation_indirect_target as indirect
    from inertia.ir.real16_nested_return import ProbeCensus8616

    helper = 0x1344
    probe = bytes.fromhex("598bdc2bd8720a3b1eb60072048be3ffe1ebfe")
    project, boot, old, _, module, digest = _switch_world(2, probe=probe, helper=helper)
    cache = ProbeCensus8616()

    def replay(argument, *, changed=False):
        spec = replace(
            _switch_admission(boot, old, module, digest, argument).spec,
            entry_offset=0x304, range_start=0x1304,
            native_sha256=hashlib.sha256(module[0x304:CODE_END - 0x1000]).hexdigest(),
        )
        admission = admit_declared_function_entry_8616(
            spec, source=boot.source, loaded_module=module, environment_sha256=digest,
        )
        ctx, seed, _ = indirect._declared_discovery_context_8616(project, admission, boot, _recompute)
        if changed:
            project.loader.memory.store(helper, b"\x90")
        return indirect._walk_to_stop_8616(
            ctx, 0x1304, seed, admission,
            call_handler=partial(indirect._declared_probe_return, probes=cache),
        )

    assert replay(1).state.registers["bx"] == 1
    assert replay(3).state.registers["bx"] == 3
    assert cache.hits == 1
    assert replay(1, changed=True) is None
    assert cache.hits == 1


def _selector_path(case):
    from inertia.ir import declared_selector_invariant as selector

    project, boot, root, callee = _path_fixture(case)

    def resolve(instruction):
        return resolve_direct_call_target_from_instruction_8616(project, instruction)

    index, pending = build_declared_entry_index_8616(project, (root, callee), resolve, None, boot, _recompute)
    assert not pending
    call_owner.install_real16_invocation_source_8616(
        project, call_owner.Real16InvocationSource8616(boot, _recompute, index, function_entries=(root, callee)),
    )
    source = call_owner._invocation_premise_source_8616(project)
    boundary = exact_function_range_boundary_8616(project, root.spec.range_start, root.spec.range_end)
    artifact = census.real16_native_census_import_8616(project, boundary)
    link = census.DeclaredFunctionEntryLink8616(root, artifact, boundary)
    return project, selector.prove_declared_selector_invariant_8616(project, source, link)


@pytest.mark.parametrize("case", ["loop", "missing"])
def test_selector_path_consumes_only_a_complete_root_replay(case):
    from inertia.ir import declared_selector_invariant as selector

    project, proof = _selector_path(case)
    if case == "missing":
        assert proof.status is selector.InvariantStatus.REFUSED
        return
    assert proof.status is selector.InvariantStatus.PROVEN_CONDITIONAL, proof.obligations
    assert proof.path_binding is not None
    assert proof.path_binding.current(project)
    assert len(proof.path_binding.visits) == 4
    binding = proof.path_binding
    assert binding.balanced_near_call(0x1024, HEAD, 0x1027)
    assert not binding.balanced_near_call(0x1024, HEAD, 0x1028)
    assert not binding.balanced_near_call(0x1024, HEAD + 1, 0x1027)
    damaged = replace(binding, frames=(*binding.frames[:-1], (40, 41)))
    assert not damaged.balanced_near_call(0x1024, HEAD, 0x1027)
    block = census._callsite_block_8616(proof.root_link.artifact, 0x1024)
    projection = selector.selector_callsite_8616(proof, block, block.instrs[-1], HEAD, 0x1027)
    assert projection is not None
    assert selector.consume_declared_selector_cs_preservation_8616(project, projection)
    from inertia.alias.scoped_call_stack_context import ScopedCallStackContext8616
    context = ScopedCallStackContext8616(chain_artifact=proof.root_link.artifact, declared_calls=(projection,))
    assert context.same_declared_path(replace(context))
    assert not context.same_declared_path(replace(context, chain_artifact=None))
    assert not context.same_declared_path(replace(context, declared_calls=()))
    project.loader.memory.store(0x131E, b"\x90")
    assert not proof.path_binding.current(project)
    assert not selector.consume_declared_selector_cs_preservation_8616(project, projection)


def test_scoped_frame_coordinates_do_not_change_universal_proof():
    from inertia.alias.call_stack_positions import _call_coordinates
    from inertia.alias.scoped_call_stack_context import ScopedCallStackContext8616
    from inertia.ir import declared_selector_invariant as selector
    from inertia.ir.call_stack_coordinates import CallStackCoordinateRefusal8616, IRCallStackCoordinates8616
    from inertia.ir.core import IRCallStackEffect8616
    from inertia.semantics.call_stack_coordinate_source import CallStackCoordinateSource8616
    from inertia.semantics.callsite_summary import CallsiteSummary8616

    project, proof = _selector_path("loop")
    block = census._callsite_block_8616(proof.root_link.artifact, 0x1024)
    row = block.instrs[-1]
    edge = selector.selector_callsite_8616(proof, block, row, HEAD, 0x1027)
    context = ScopedCallStackContext8616(chain_artifact=proof.root_link.artifact, declared_calls=(edge,))
    summary = CallsiteSummary8616(row.addr, HEAD, 0x1027, None, None, (), None, None, None)
    coords = IRCallStackCoordinates8616(
        row.addr, HEAD, 0x1027, 2, source=CallStackCoordinateSource8616(project, summary, row, block, None),
        refusals=(CallStackCoordinateRefusal8616.CALLEE_STACK_EFFECT_UNPROVEN,),
    )

    def with_effect(coordinates):
        return replace(row, call_stack_effect=IRCallStackEffect8616(stack_coordinates=coordinates))

    assert _call_coordinates(with_effect(coords)) is None
    assert context.declared_coordinates(with_effect(coords)) is coords
    for changed in (replace(coords, return_frame_bytes=4), replace(coords, return_addr=0x1028),
                    replace(coords, target_addr=HEAD + 2), replace(coords, refusals=()),
                    replace(coords, net_sp_delta=2), replace(coords, callee_purged_bytes=2)):
        assert context.declared_coordinates(with_effect(changed)) is None


def test_declared_call_positions_survive_only_a_reproved_projection():
    from inertia.alias.scoped_call_stack_positions import prove_scoped_call_stack_position_8616
    from inertia.ir.ssa_function import build_x86_16_function_ssa
    from inertia.lowering.entry_stack_pointer_capture import ScopedCallPositionAuthority8616, _reproject_capture_use
    from inertia.lowering.scoped_call_overlay import effective_scoped_call_inputs_8616
    from inertia.semantics.call_outputs import materialize_call_outputs_8616
    from inertia.semantics.call_stack_effect_pipeline import CallSemanticProjection8616
    from inertia.semantics.call_stack_effects import materialize_call_stack_effects_8616

    project, _ = _selector_path("loop")
    codegen = SimpleNamespace(project=project)
    entry = pipeline.prepare_declared_entry_pipeline_8616(project, codegen, 0x1020)
    assert isinstance(entry, pipeline.DeclaredEntryPipeline8616)
    pipeline.retain_declared_entry_pipeline_8616(codegen, entry)
    raw = entry.bundle.artifact

    from inertia.semantics.callsite_summary import CallsiteSummary8616

    summary = CallsiteSummary8616(0x1024, HEAD, 0x1027, "near", 1, (2,), None, None, None, push_arg_instruction_addrs=(0x1023,))

    def regenerate():
        effects = materialize_call_stack_effects_8616(raw, {0x1024: summary}, project=project)
        outputs = materialize_call_outputs_8616(effects.function, {})
        source = outputs.function
        ssa = build_x86_16_function_ssa(source)
        codegen._inertia_vex_ir_function_ssa = ssa
        codegen._inertia_call_semantic_projection_8616 = CallSemanticProjection8616(raw, effects, outputs, ssa)
        context, caller = effective_scoped_call_inputs_8616(codegen, source, None, None)
        assert caller is entry.scope and context is not None
        return source, context

    previous, context = regenerate()
    block = census._callsite_block_8616(previous, 0x1024)
    index = next(i for i, row in enumerate(block.instrs) if row.op == "CALL")
    result = prove_scoped_call_stack_position_8616(previous, block.addr, index, entry.scope, None, context=context)
    assert result.failure is None
    use = ScopedCallPositionAuthority8616(result)
    current, second = regenerate()
    assert previous is not current
    fresh = _reproject_capture_use(use, current, second, entry.scope)
    assert fresh is not use and fresh.position == use.position
    assert fresh.result.artifact is current
    assert _reproject_capture_use(use, current, second, replace(entry.scope)) is use
    project.loader.memory.store(0x131E, b"\x90")
    assert _reproject_capture_use(use, current, second, entry.scope) is use
    assert second.call_deltas_for(entry.scope, current) is None


def test_selector_prefers_complete_declared_path_for_distinct_callsites():
    """Two calls to a declared switch retain the exact caller path and frames."""
    from inertia.ir import declared_selector_invariant as selector
    from inertia.ir.declared_selector_scoped_callee import ScopedSelectorCollection8616

    project, proof = _selector_path("ok")
    assert proof.status is selector.InvariantStatus.PROVEN_CONDITIONAL, proof.obligations
    binding = proof.path_binding
    assert binding is not None and binding.current(project)
    assert binding.balanced_near_call(0x1024, HEAD, 0x1027)
    assert binding.balanced_near_call(0x1029, HEAD, 0x102C)
    assert not binding.balanced_near_call(0x1024, HEAD, 0x102C)

    demands = ScopedSelectorCollection8616(project, proof.source, proof.root_link)
    budget = selector._Budget(float("inf"), selector._SHARED_WORK_LIMIT_8616)
    obligations = []
    for site in (0x1024, 0x1029):
        target, kept = selector._resolve_uncached_call_8616(
            project, proof.declared_entry, HEAD, site, budget, obligations, {}, demands, {}, {},
        )
        assert target == HEAD and "cs" in kept
    assert not obligations
    assert not demands.attempted


@pytest.mark.parametrize("scale", ["01db", "03db"])
def test_switch_word_bounds_dispatch_replays_native_add(scale: str) -> None:
    """The strict upper bound and both doubling encodings bind all four table slots."""
    from inertia.ir.declared_switch_dispatch import assess_declared_switch_8616

    variant = SWITCH[:8] + bytes.fromhex("83fb04 7319 " + scale) + SWITCH[15:]
    project, boot, old, _, module, digest = _switch_world(3, switch=variant)
    admission = _switch_admission(boot, old, module, digest, 3)
    result = assess_declared_switch_8616(project, admission, boot=boot, boot_recompute=_recompute)
    assert result.failure is None and result.observed_index == 3
    assert result.guard is not None and result.guard.default_addr == 0x1330
    assert result.targets == (0x131E, 0x1323, 0x1323, 0x132A)
    assert result.dispatch_keys == (0, 2, 4, 6)
    assert result.materialized_count == 4 and not result.failure_count


@pytest.mark.parametrize("argument,known,table", [(0, False, True), (4, True, True), (2, True, False)])
def test_abstract_switch_guard_forgets_the_invocation_index(argument, known, table):
    """Only CS, SS, SP and the declared table may support the entry-wide transfer."""
    from inertia.ir.declared_switch_dispatch import assess_declared_switch_8616

    project, boot, old, _, module, digest = _switch_world(argument, known_argument=known)
    admission = _switch_admission(boot, old, module, digest, argument, known_argument=known, table=table)
    result = assess_declared_switch_8616(
        project, admission, boot=boot, boot_recompute=_recompute, abstract_guard=True,
    )
    assert result.observed_index is None
    if table:
        assert result.failure is None
        assert result.guard is not None and result.guard.default_addr == 0x1330
        assert result.targets == (0x131E, 0x1323, 0x1323, 0x132A)
        assert result.entry_registers == (("cs", 0x100), ("ss", 0x200), ("sp", 0x7C))
        assert result.materialized_count == 4 and not result.failure_count
    else:
        assert result.failure is not None and not result.targets and not result.materialized_count


def test_abstract_switch_guard_rejects_pre_dispatch_table_store():
    """An unknown AX write cannot authenticate even an unobserved table word."""
    from inertia.ir.declared_switch_dispatch import assess_declared_switch_8616

    # Replace the first eight bytes with a CS store, MOV BX,DX and two NOPs.
    variant = bytes.fromhex("2e a3 3f03 8bda 9090") + SWITCH[8:]
    project, boot, old, _, module, digest = _switch_world(2, switch=variant)
    admission = _switch_admission(boot, old, module, digest, 2)
    result = assess_declared_switch_8616(
        project, admission, boot=boot, boot_recompute=_recompute, abstract_guard=True,
    )
    assert result.guard is not None
    assert result.failure is not None and not result.targets and not result.entry_registers


def test_abstract_switch_guard_preserves_exhausted_prefix(monkeypatch) -> None:
    """A failed prefix walk after a deadline cannot become a semantic refusal."""
    from inertia.ir import invocation_indirect_target as indirect
    from inertia.ir.declared_switch_dispatch import SwitchFailure8616, assess_declared_switch_8616
    from inertia.ir.real16_invocation_domain import Real16InvocationFailure8616

    project, boot, admission = _switch_entry(2)

    def expired(ctx, *_args, **_kwargs):
        ctx.deadline = 0.0
        return None

    monkeypatch.setattr(indirect, "_walk_to_stop_8616", expired)
    result = assess_declared_switch_8616(
        project, admission, boot=boot, boot_recompute=_recompute, abstract_guard=True,
    )
    assert result.failure is SwitchFailure8616.RESOURCE
    assert result.resource_failure is Real16InvocationFailure8616.CENSUS_DEADLINE_EXCEEDED
    assert not result.targets


@pytest.mark.parametrize("damage", [None, "lost_arm", "lost_edge", "missing_dispatch", "wrong_position"])
def test_abstract_switch_graph_binds_every_arm_and_keeps_the_singleton_private(monkeypatch, damage):
    """A repeated arm occupies two ordered slots but just one CFG edge."""
    from inertia.ir import vex_import
    from inertia.ir.declared_switch_dispatch import SwitchFailure8616, assess_declared_switch_8616

    project, boot, admission = _switch_entry(2)
    observed = declared_entry_boundary_8616(project, admission, boot=boot, boot_recompute=_recompute)
    assert observed is not None and len(observed.boundary.conditional_edges) == 1
    original = vex_import.raw_x86_16_function_bundle_8616

    def distorted(*args, **kwargs):
        bundle = original(*args, **kwargs)
        blocks = []
        for block in bundle.artifact.blocks:
            if block.addr == 0x132A and damage == "lost_arm":
                continue
            if block.addr == 0x1317:
                if damage == "lost_edge":
                    block = replace(block, successor_addrs=(0x1323,))
                if damage == "missing_dispatch":
                    block = replace(block, refusals=())
                if damage == "wrong_position":
                    terminal = replace(block.instrs[-1], addr=0x1317)
                    block = replace(block, instrs=(*block.instrs[:-1], terminal))
            blocks.append(block)
        return replace(bundle, artifact=replace(bundle.artifact, blocks=tuple(blocks)))

    if damage:
        monkeypatch.setattr(vex_import, "raw_x86_16_function_bundle_8616", distorted)
    result = assess_declared_switch_8616(
        project, admission, boot=boot, boot_recompute=_recompute, abstract_guard=True,
    )
    if damage:
        assert result.failure is SwitchFailure8616.GRAPH
        assert result.dispatch_keys == ()
        assert result.graph is None and not result.targets and not result.materialized_count
        return
    assert result.graph is not None
    assert result.dispatch_keys == (0, 2, 4, 6)
    assert result.targets == (0x131E, 0x1323, 0x1323, 0x132A)
    assert dict(result.graph.successors) == {
        HEAD: (0x1317, 0x1330), 0x1317: (0x131E, 0x1323, 0x132A), 0x131E: (0x1321,),
        0x1321: (0x1337,), 0x1323: (0x1321,), 0x132A: (0x1321,), 0x1330: (0x1321,), 0x1337: (),
    }
    assert dict(result.graph.block_sizes)[0x131E] == 3
    assert result.observed_index is None
    assert len(observed.boundary.conditional_edges) == 1
    assert exact_function_range_boundary_8616(project, HEAD, CODE_END) is None


def test_abstract_switch_graph_rejects_a_changed_unobserved_arm(monkeypatch):
    """Changing only an immediate leaves successor and instruction addresses identical."""
    from inertia.ir import vex_import
    from inertia.ir.declared_switch_dispatch import SwitchFailure8616, assess_declared_switch_8616

    project, boot, admission = _switch_entry(2)
    original = vex_import.raw_x86_16_import_bundle_for_artifact_8616

    def change_arm(*args, **kwargs):
        bound = original(*args, **kwargs)
        project.loader.memory.store(0x131F, b"\x0b")
        return bound

    monkeypatch.setattr(vex_import, "raw_x86_16_import_bundle_for_artifact_8616", change_arm)
    result = assess_declared_switch_8616(
        project, admission, boot=boot, boot_recompute=_recompute, abstract_guard=True,
    )
    assert result.failure is SwitchFailure8616.STALE
    assert result.graph is None and not result.targets


@pytest.mark.parametrize("changed", [False, True])
def test_switch_graph_default_jump_requires_the_exact_native_successor(monkeypatch, changed):
    """A default-arm relative branch is bound only under the guard's proven CS."""
    from inertia.ir import invocation_indirect_target as indirect
    from inertia.ir.declared_switch_dispatch import assess_declared_switch_8616

    project, boot, admission = _switch_entry(2)
    if changed:
        monkeypatch.setattr(indirect, "_return_path_jump_8616", lambda *_args: 0x1323)
    result = assess_declared_switch_8616(
        project, admission, boot=boot, boot_recompute=_recompute, abstract_guard=True,
    )
    assert result.graph is not None
    if changed:
        assert result.graph.pending_relative == (0x1330,)
        assert not result.graph.bound_relative
    else:
        assert result.graph.bound_relative == ((0x1330, 0x1321),)
        assert not result.graph.pending_relative


@pytest.mark.parametrize("lost", [None, 0, 65536])
def test_switch_terminal_key_requires_every_distinct_register_word(monkeypatch, lost):
    """Do not invent the register value from the slot number when transfer loses it."""
    from inertia.ir import declared_switch_dispatch as dispatch

    project, boot, admission = _switch_entry(2)
    transfer = dispatch.indirect._transfer_discovery_block

    def damaged(ctx, artifact, block, state):
        result = transfer(ctx, artifact, block, state)
        if block.addr == 0x1317 and state.registers.get("bx") == 3:
            registers = result[1].registers
            if lost is None:
                registers.pop("bx")
            else:
                registers["bx"] = lost
        return result

    monkeypatch.setattr(dispatch.indirect, "_transfer_discovery_block", damaged)
    result = dispatch.assess_declared_switch_8616(
        project, admission, boot=boot, boot_recompute=_recompute, abstract_guard=True,
    )
    assert result.graph is not None
    assert result.dispatch_keys == ()


def test_switch_terminal_keys_follow_exchange_after_ax_guard():
    """AX decides the guard but the CS-relative table is indexed through BX."""
    from inertia.ir.declared_switch_dispatch import assess_declared_switch_8616

    variant = SWITCH[:6] + bytes.fromhex("92 83f803 771a d1e0 93") + SWITCH[15:]
    project, boot, old, _, module, digest = _switch_world(3, switch=variant)
    admission = _switch_admission(boot, old, module, digest, 3)
    result = assess_declared_switch_8616(
        project, admission, boot=boot, boot_recompute=_recompute, abstract_guard=True,
    )
    assert result.failure is None and result.guard is not None
    assert result.guard.index.value == "ax"
    assert result.dispatch_keys == (0, 2, 4, 6)
    assert result.guard.table_index.value == "bx"
