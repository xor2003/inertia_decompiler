"""Layer: IR tests.
Responsibility: try authenticated universal control before selecting a caller scope.
"""
from dataclasses import replace

import pytest

from inertia.ir import declared_entry_pipeline as owner
from inertia.ir import entry_domain_call_preservation as source_owner
from inertia.ir import vex_import
from inertia.ir.entry_domain_call_preservation import install_real16_invocation_source_8616
from inertia.pipeline.errors import PipelineHardError
from tests.ir.test_near_call_entry_pipeline import _installed

pytestmark = pytest.mark.decompiler


@pytest.mark.parametrize('kind', ['leaf', 'call', 'native_changed'])
def test_universal_control_avoids_irrelevant_caller_ambiguity(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    """Only complete unchanged universal control bypasses conditional entry."""
    surface, source = _installed()
    index = source.callsite_index
    rows = index.for_target(surface.boundary.addr)
    index = replace(index, _entries_by_normalized_target={surface.boundary.addr: rows * 2})
    source = replace(source, callsite_index=index)
    install_real16_invocation_source_8616(surface.project, source)
    if kind != 'call':
        surface.project.loader.memory.store(surface.boundary.addr, bytes.fromhex('909090'))
    monkeypatch.setattr(source_owner, '_exact_boundary_for_8616', lambda *_args: surface.boundary)
    original = vex_import.raw_x86_16_function_bundle_8616

    def raw(project: object, boundary: object) -> object:
        bundle = original(project, boundary)
        if kind == 'native_changed':
            surface.project.loader.memory.store(0x1021, b'\x00')
        return bundle

    monkeypatch.setattr(vex_import, 'raw_x86_16_function_bundle_8616', raw)
    if kind == 'leaf':
        assert owner._prepare_pending_native_entry_8616(surface.project, source, surface.boundary.addr) is None
    else:
        with pytest.raises(PipelineHardError, match='native entry scoped CFG is unproved'):
            owner._prepare_pending_native_entry_8616(surface.project, source, surface.boundary.addr)


def test_lookup_alias_does_not_select_native_call_pipeline(monkeypatch: pytest.MonkeyPatch) -> None:
    """A normalized lookup hit alone cannot request an exact native entry view."""
    surface, source = _installed()
    entry = surface.boundary.addr
    alias = entry + 1
    rows = source.callsite_index.for_target(entry)
    assert rows and all(row.encoded_near_coordinates()[1] == entry for row in rows)
    index = replace(source.callsite_index, _entries_by_normalized_target={alias: rows})
    source = replace(source, callsite_index=index)
    install_real16_invocation_source_8616(surface.project, source)
    assert index.for_target(alias)
    monkeypatch.setattr(source_owner, "_exact_boundary_for_8616",
                        lambda *_args: pytest.fail("lookup alias requested a conditional boundary"))
    assert owner._prepare_pending_native_entry_8616(surface.project, source, alias) is None


@pytest.mark.parametrize("return_opcode", ["e1", "e2"])
def test_universal_jump_after_proved_call(return_opcode: str) -> None:
    """Require the saved return register on the helper's only returning path."""
    from inertia.ir.entry_jump_transport import prove_entry_jump_transport_8616
    from tests.ir.test_near_call_preservation import _CODE, _surface

    # CALL forward to a stack probe, followed by a jump crossing a paragraph.
    # The probe takes the return IP from the stack into CX. JMP DX is foreign.
    probe = bytes.fromhex("59 8bdc 2bd8 720a 3b1eec00 7204 8be3 ff" + return_opcode + " 33c0 e9d0ff")
    code = _CODE[:-4] + bytes.fromhex("e80f00") + b"\x90" * 13 + bytes.fromhex("ebee") + probe
    surface = _surface(code, root_end=0x1022, target=0x1022)
    bundle = vex_import.raw_x86_16_function_bundle_8616(surface.project, surface.boundary)
    assert owner._universal_pending_control_complete_8616(
        surface.project, bundle, surface.boundary,
    ) is (return_opcode == "e1")

    transport = prove_entry_jump_transport_8616(surface.project, surface.boundary)
    assert transport.application is not None
    assert bool(transport.application.applied) is (return_opcode == "e1")
    if return_opcode == "e1":
        assert transport.application.applied[0].target == 0x1010
        # Mutating only the callee must also revoke the retained proof.
        assert transport.proof is not None
        (record,) = transport.proof.call_preservations
        assert record.complete_for(None)
        surface.project.loader.memory.store(0x1032, b"\xe2")
        assert not record.complete_for(None)
        assert not owner._universal_pending_control_complete_8616(
            surface.project, bundle, surface.boundary,
        )
        refreshed = prove_entry_jump_transport_8616(surface.project, surface.boundary)
        assert refreshed.application is not None and not refreshed.application.applied


@pytest.mark.parametrize("mixed", [False, True])
def test_call_collection_requires_reachable_window_gain(monkeypatch: pytest.MonkeyPatch, mixed: bool) -> None:
    """Whole-entry proof needs every target, while conversion can use a subset."""
    from inertia.cli.project_loading import _build_project_from_bytes
    from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
    from inertia.ir import entry_jump_transport as transport

    root = 0x11000
    # A taken JNZ skips the forward JMP. The forward target wraps for
    # CS=0101h. The optional back edge stays in the joint fetch interval.
    code = bytes.fromhex("e82d00 7502 eb09") + b"\x90" * 9
    code += bytes.fromhex("ebee" if mixed else "c3")
    project = _build_project_from_bytes(code.ljust(48, b"\x90") + b"\xc3", base_addr=root, entry_point=root)
    boundary = exact_function_range_boundary_8616(project, root, root + len(code))
    assert boundary is not None
    bundle = vex_import.raw_x86_16_function_bundle_8616(project, boundary)
    calls = []

    def collect(*args: object, universal_only: bool) -> tuple[()]:
        """Count actual call-proof requests without supplying evidence."""
        assert universal_only
        calls.append(args)
        return ()

    monkeypatch.setattr(transport, "_entry_domain_call_preservations_8616", collect)
    assert not owner._universal_pending_control_complete_8616(project, bundle, boundary)
    assert not calls
    result = transport.prove_entry_jump_transport_8616(project, boundary)
    assert result.proof is not None
    assert result.proof.stats.normalized_fact_count == 1 + int(mixed)
    assert not result.proof.admitted
    assert len(calls) == int(mixed)


def test_stack_probe_target_must_survive_near_ip_wrap() -> None:
    """A helper signature at only one possible destination cannot certify CS."""
    from inertia.cli.project_loading import _build_project_from_bytes
    from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
    from inertia.ir.entry_jump_transport import prove_entry_jump_transport_8616

    root = 0x11010
    code = bytes.fromhex("e80f00") + b"\x90" * 13 + bytes.fromhex("ebee")
    probe = bytes.fromhex("59 8bdc 2bd8 720a 3b1eec00 7204 8be3 ffe1 33c0 e9d0ff")
    project = _build_project_from_bytes(code + probe, base_addr=root, entry_point=root)
    boundary = exact_function_range_boundary_8616(project, root, root + len(code))
    assert boundary is not None
    targets = {
        base + ((root + 3 + 15 - base) & 0xFFFF)
        for base in range(0, root + 1, 16)
        if root + 2 - base <= 0xFFFF
    }
    assert targets == {0x1022, 0x11022}
    bundle = vex_import.raw_x86_16_function_bundle_8616(project, boundary)
    assert not owner._universal_pending_control_complete_8616(project, bundle, boundary)
    transport = prove_entry_jump_transport_8616(project, boundary)
    assert transport.proof is not None and not transport.proof.admitted
    assert transport.application is not None and not transport.application.applied


def test_universal_collection_does_not_request_a_conditional_premise(monkeypatch):
    """A backward target needs an entry scope that this consumer cannot use."""
    from inertia.cli.project_loading import _build_project_from_bytes
    from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
    from inertia.ir.entry_jump_transport import universal_entry_call_records_8616
    from tests.ir.source_module import load_source_module

    root = 0x11020
    project = _build_project_from_bytes(
        bytes.fromhex("c3") + bytes.fromhex("90") * 31 + bytes.fromhex("e8ddff c3"),
        base_addr=root - 32, entry_point=root,
    )
    boundary = exact_function_range_boundary_8616(project, root, root + 4)
    assert boundary is not None
    bundle = vex_import.raw_x86_16_function_bundle_8616(project, boundary)
    collector = load_source_module("inertia.ir.entry_domain_call_preservation")
    attempts = []
    monkeypatch.setattr(collector, "_invocation_premise_source_8616", lambda project: attempts.append(project))
    monkeypatch.setattr(
        vex_import, "collect_entry_domain_call_preservations_8616",
        collector.collect_entry_domain_call_preservations_8616,
    )
    assert not universal_entry_call_records_8616(project, boundary, bundle.artifact)
    assert not attempts
    records = vex_import._entry_domain_call_preservations_8616(project, boundary, root, bundle.artifact)
    assert len(records) == 1
    assert records[0].failure is not None
    assert attempts == [project]


@pytest.mark.parametrize("selector,pop,accepted", [(0x100, 0x59, True), (0x101, 0x59, False), (0x100, 0x58, False)])
def test_switch_inventory_only_binds_byte_proved_entry_probe(selector, pop, accepted):
    """Keep table edges conditional even when the first CALL preserves CS."""
    from inertia.cli.project_loading import _build_project_from_bytes
    from inertia.frontend.x86_16.frontend_direct_callsite_index import registered_decoded_callsite_index_8616
    from inertia.frontend.x86_16.frontend_function_boundary import mapped_entry_function_boundary_8616
    from inertia.frontend.x86_16.frontend_switch_inventory import mapped_switch_edges_8616

    root = 0x1000
    code = bytes.fromhex("e81300 83fb027309d1e32effa71200 c3c3c3 0f001000")
    helper = bytes([pop]) + bytes.fromhex("8bdc2bd8720a3b1eb60072048be3ffe1ebfe")
    project = _build_project_from_bytes(code + helper, base_addr=root, entry_point=root)
    assert mapped_entry_function_boundary_8616(project, root) is None
    edges = mapped_switch_edges_8616(project, root, 0x100)
    assert len(edges) == 2
    boundary = mapped_entry_function_boundary_8616(project, root, conditional_edges=edges)
    assert boundary is not None
    bundle = vex_import.raw_x86_16_function_bundle_8616(project, boundary)
    assert registered_decoded_callsite_index_8616(project, root) is None
    records = vex_import._switch_entry_probe_records_8616(project, bundle.artifact, selector)
    assert bool(records) == accepted
    if accepted:
        record, = records
        assert record.helper_evidence is not None and record.failure is None
        assert record.boundary.conditional_edges == edges
    assert mapped_entry_function_boundary_8616(project, root) is None
    assert registered_decoded_callsite_index_8616(project, root) is None
