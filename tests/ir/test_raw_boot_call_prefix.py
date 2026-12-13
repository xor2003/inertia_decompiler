"""Raw-boot record-backed prefix retry regression.

Layer: tests.
Responsibility: pin the exact ``CALL_BOUNDARY_UNPROVEN`` retry contract.

Fixture provenance: genuine MZ relocated at linear ``0x1000``. The boot
head JMPs over a NOP gap to ``0x1020``, which CALLs the leaf at ``0x1040``
and JMPs back to the pending selector-window block at ``0x1010`` whose own
CALL ``0x1080`` is the callsite. The prior interior call sits at a
*higher* address than the callsite, so only CFG ancestry — never numeric
address order — can select the records the raw census needs.

Obligation: the record-free raw proof refuses ``CALL_BOUNDARY_UNPROVEN``;
the registered premise route must retry exactly that failure with
independently proven prefix records before demanding whole-caller
coverage. Mutation, absent-evidence, and selection controls pin the
refusal legs.
"""
from __future__ import annotations

import io
from collections.abc import Iterator
from dataclasses import replace

import angr
import pytest

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    build_boundary_direct_callsite_index_8616,
)
from inertia.frontend.x86_16.frontend_function_boundary import (
    exact_function_range_boundary_8616,
)
from inertia.ir import entry_domain_call_preservation as owner
from inertia.ir import real16_invocation_domain as domain
from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr
from inertia.ir.real16_boot_entry_link import RawBootEntrySurface8616
from inertia.ir.real16_invocation_domain import (
    Real16InvocationFailure8616,
    Real16InvocationKind8616,
    prove_real16_raw_boot_invocation_domain_8616,
    real16_native_census_import_8616,
)
from inertia.lowering.analysis_helpers import (
    resolve_direct_call_target_from_instruction_8616,
)
from tools.dosunit.runtime.real16_program_boot import program_from_mz_bytes
from tools.dosunit.runtime.real16_replay_model import LinearRange

HEAD = 0x1000
CALLSITE = 0x1010
PREFIX_CALL = 0x1020
PREFIX_CALLEE = 0x1040


def _mz(image: bytes) -> bytes:
    """Build a source-bound MZ with an initialized stack disjoint from code."""
    header = bytearray(32)
    header[:2] = b"MZ"
    values = {2: (32 + len(image)) % 512, 4: (32 + len(image) + 511) // 512,
              8: 2, 10: 0x10, 12: 0x20, 14: 0x10, 16: 0x100, 24: 0x1c}
    for offset, value in values.items():
        header[offset:offset + 2] = value.to_bytes(2, "little")
    return bytes(header) + image


def _recompute(boot: object) -> object:
    """Reconstruct source authority without borrowing its derived entry."""
    return program_from_mz_bytes(boot.source, boot.environment, code_ranges=boot.image.code_ranges)


def _prefix_world(*, second_call: bool = False, returns: bool = True) -> tuple:
    """Retain genuine bytes, frontend census and raw native IR.

    ``eb 1e`` at the head jumps to the prior CALL at ``0x1020``; that
    block calls the ``0x1040`` RET leaf and jumps back to the pending
    selector-window block at ``0x1010`` — the callsite — which calls the
    ``0x1080`` RET leaf and returns.
    """
    from tools.dosunit.runtime.real16_program_boot import ProgramEnvironment

    image = bytearray(b"\x90" * 0x81)
    image[:2] = bytes.fromhex("eb1e")
    image[0x10:0x14] = bytes.fromhex("e86d00c3")
    prefix = bytes.fromhex("e81d00 e81a00 ebe8" if second_call else "e81d00 ebeb")
    image[0x20:0x20 + len(prefix)] = prefix
    head_end = PREFIX_CALL + len(prefix)
    image[0x40] = 0xC3 if returns else 0xF4
    image[0x80] = 0xC3
    environment = ProgramEnvironment(
        psp_segment=0xF0, allocation=bytes(0x300),
        registers=tuple(
            (name, 0)
            for name in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eflags")
        ),
        fs=0, gs=0,
    )
    boot = program_from_mz_bytes(
        _mz(bytes(image)),
        environment,
        code_ranges=(
            LinearRange(HEAD, head_end - HEAD),
            LinearRange(0x1040, 1),
            LinearRange(0x1080, 1),
        ),
    )
    arch = Arch86_16()
    arch.bits = 32
    project = angr.Project(
        io.BytesIO(boot.image.chunks[0][1]),
        main_opts={
            "backend": "blob",
            "arch": arch,
            "base_addr": 0x1000,
            "entry_point": 0x1000,
        },
        auto_load_libs=False,
    )
    boundary = exact_function_range_boundary_8616(project, HEAD, head_end)
    assert boundary is not None
    raw = real16_native_census_import_8616(project, boundary)
    assert raw is not None
    return project, boundary, raw, boot


def _resolver(project: object):
    """Bind the public direct-call decoder to one loaded image."""
    return lambda instruction: resolve_direct_call_target_from_instruction_8616(
        project, instruction
    )


def _install(
    monkeypatch: pytest.MonkeyPatch, project: object, boundary: object, boot: object,
) -> owner.Real16InvocationSource8616:
    """Install the typed source and bind the exact boot-boundary seam."""
    index = build_boundary_direct_callsite_index_8616(
        boundary, direct_target_resolver=_resolver(project)
    )
    source = owner.Real16InvocationSource8616(boot, _recompute, index)
    owner.install_real16_invocation_source_8616(project, source)
    original = owner._exact_boundary_for_8616
    monkeypatch.setattr(
        owner,
        "_exact_boundary_for_8616",
        lambda current, head: boundary
        if current is project and head == HEAD
        else original(current, head),
    )
    return source


def test_record_free_raw_boot_refuses_unproven_prefix_call() -> None:
    """The identical raw surface cannot cross an unrecorded interior CALL."""
    project, boundary, raw, boot = _prefix_world()
    premise = prove_real16_raw_boot_invocation_domain_8616(
        project, RawBootEntrySurface8616(raw, boundary), CALLSITE,
        boot=boot, boot_recompute=_recompute,
    )
    assert premise.failure is Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    assert not premise.complete


@pytest.mark.usefixtures("_intercept_call_spies")
def test_raw_boot_retry_collects_only_cfg_prefix_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Orchestration retries CALL_BOUNDARY with ancestor-path records only."""
    project, boundary, _raw, boot = _prefix_world()
    source = _install(monkeypatch, project, boundary, boot)
    seen: list[tuple[object, ...]] = []
    original = owner.collect_entry_domain_call_preservations_8616

    def observed(*args: object, **kwargs: object) -> object:
        records = original(*args, **kwargs)
        seen.append(records)
        return records

    monkeypatch.setattr(
        owner, "collect_entry_domain_call_preservations_8616", observed
    )
    premise = owner._registered_invocation_premise_8616(
        project, HEAD, CALLSITE, source, owner._PremiseResolution8616()
    )
    assert premise is not None
    assert premise.complete
    assert premise.kind is Real16InvocationKind8616.RAW_BOOT_ENTRY_PATH
    assert premise.callsite_addr == CALLSITE
    collected = {
        record.callsite_addr
        for records in seen
        for record in records
        if record.artifact is premise.chain.artifact
    }
    # The CALL at 0x1020 sits above the callsite numerically but precedes it
    # on the CFG; the callsite row itself and non-ancestor calls are absent.
    assert collected == {PREFIX_CALL}


@pytest.mark.usefixtures("_intercept_call_spies")
def test_raw_boot_prefix_records_require_target_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Absent target evidence keeps the record and the premise refused."""
    project, boundary, _raw, boot = _prefix_world()
    source = _install(monkeypatch, project, boundary, boot)
    seen: list[tuple[object, ...]] = []
    original = owner.collect_entry_domain_call_preservations_8616

    def observed(*args: object, **kwargs: object) -> object:
        records = original(*args, **kwargs)
        seen.append(records)
        return records

    monkeypatch.setattr(
        owner, "collect_entry_domain_call_preservations_8616", observed
    )
    monkeypatch.setattr(
        owner,
        "_premise_target_resolver_8616",
        lambda project: lambda instruction: None,
    )
    premise = owner._raw_boot_invocation_premise_8616(
        project, HEAD, CALLSITE, source, owner._PremiseResolution8616()
    )
    assert premise is not None
    assert premise.failure is Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    assert not premise.complete
    refused = [
        record
        for records in seen
        for record in records
        if record.artifact is premise.chain.artifact
    ]
    assert [record.callsite_addr for record in refused] == [PREFIX_CALL]
    assert all(record.failure is not None for record in refused)


def test_raw_boot_prefix_premise_rejects_mutated_callee_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bytes mutated under a proven interior call revoke the retained premise."""
    project, boundary, _raw, boot = _prefix_world()
    source = _install(monkeypatch, project, boundary, boot)
    premise = owner._registered_invocation_premise_8616(
        project, HEAD, CALLSITE, source, owner._PremiseResolution8616()
    )
    assert premise is not None and premise.complete
    project.loader.memory.store(PREFIX_CALLEE, b"\xf4")
    assert not premise.complete
    assert (
        owner._registered_invocation_premise_8616(
            project, HEAD, CALLSITE, source, owner._PremiseResolution8616()
        )
        is None
    )


@pytest.mark.usefixtures("_intercept_call_spies")
def test_raw_boot_retry_runs_only_for_call_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A non-call-boundary refusal never triggers prefix record collection."""
    project, boundary, raw, boot = _prefix_world()
    source = _install(monkeypatch, project, boundary, boot)
    refused = prove_real16_raw_boot_invocation_domain_8616(
        project, RawBootEntrySurface8616(raw, boundary), CALLSITE,
        boot=boot, boot_recompute=_recompute,
    )
    refused = replace(
        refused, failure=Real16InvocationFailure8616.DECLARED_SERVICE_UNPROVEN
    )
    monkeypatch.setattr(
        domain,
        "prove_real16_raw_boot_invocation_domain_8616",
        lambda *args, **kwargs: refused,
    )
    monkeypatch.setattr(
        owner,
        "collect_entry_domain_call_preservations_8616",
        lambda *args, **kwargs: pytest.fail(
            "non-call-boundary refusal entered record collection"
        ),
    )
    premise = owner._raw_boot_invocation_premise_8616(
        project, HEAD, CALLSITE, source, owner._PremiseResolution8616()
    )
    assert premise is refused


def test_prefix_selection_uses_cfg_ancestors_not_address_order() -> None:
    """A numerically higher prior CALL is selected; unreachable calls are not."""
    prior_call = IRInstr("CALL", None, (), addr=0x1020)
    callsite = IRInstr("CALL", None, (), addr=0x1010)
    dead_call = IRInstr("CALL", None, (), addr=0x1040)
    head = IRBlock(
        0x1000, (IRInstr("JMP", None, (), addr=0x1000),), successor_addrs=(0x1020,)
    )
    prior = IRBlock(0x1020, (prior_call,), successor_addrs=(0x1010,))
    site = IRBlock(0x1010, (callsite,))
    unreachable = IRBlock(0x1040, (dead_call,))
    artifact = IRFunctionArtifact(0x1000, (head, site, prior, unreachable))
    assert owner._prefix_call_sites_8616(artifact, 0x1010) == frozenset({0x1020})


def test_prefix_selection_stops_at_the_callsite_row() -> None:
    """The callsite's own CALL and later rows are not preceding calls."""
    early = IRInstr("CALL", None, (), addr=0x1010)
    site = IRInstr("CALL", None, (), addr=0x1014)
    late = IRInstr("CALL", None, (), addr=0x1018)
    block = IRBlock(0x1010, (early, site, late))
    artifact = IRFunctionArtifact(0x1010, (block,))
    assert owner._prefix_call_sites_8616(artifact, 0x1014) == frozenset({0x1010})


def test_prefix_selection_refuses_unbound_or_ambiguous_callsite() -> None:
    """No unique owner block means no exact selection exists."""
    call = IRInstr("CALL", None, (), addr=0x1010)
    ambiguous = IRFunctionArtifact(
        0x1000, (IRBlock(0x1000, ()), IRBlock(0x1010, (call,)), IRBlock(0x1020, (call,)))
    )
    assert not owner._prefix_call_sites_8616(ambiguous, 0x1010)
    unbound = IRFunctionArtifact(0x1000, (IRBlock(0x1000, (call,)),))
    assert not owner._prefix_call_sites_8616(unbound, 0x1999)


@pytest.mark.parametrize("retry_boot", [False, True])
@pytest.mark.usefixtures("_intercept_call_spies")
def test_registered_retry_collects_only_its_cfg_prefix(
    monkeypatch: pytest.MonkeyPatch, retry_boot: bool,
) -> None:
    """A caller-prefix retry must not recursively resolve its own or later CALL."""
    from types import SimpleNamespace

    project = SimpleNamespace()
    early = IRInstr("CALL", None, (), addr=0x1010)
    target = IRInstr("CALL", None, (), addr=0x1014)
    late = IRInstr("CALL", None, (), addr=0x1018)
    artifact = IRFunctionArtifact(0x1010, (IRBlock(0x1010, (early, target, late)),))
    boundary = SimpleNamespace(project=project, addr=artifact.function_addr)
    parent = SimpleNamespace(caller_start=0x1000, encoded_near_coordinates=lambda: None)
    source = SimpleNamespace(
        function_entries=(), callsite_index=SimpleNamespace(for_target=lambda _head: (parent,)),
    )
    resolution = owner._PremiseResolution8616()
    selected: list[frozenset[int] | None] = []

    def collect_no_proof(*_args: object, selected_callsites: frozenset[int] | None = None, **_kwargs: object) -> tuple:
        """Observe selection while granting no evidence for any call."""
        selected.append(selected_callsites)
        return ()

    monkeypatch.setattr(owner, "collect_entry_domain_call_preservations_8616", collect_no_proof)
    monkeypatch.setattr(owner, "_boot_retry_invocation_premise_8616", lambda *_args: None)
    monkeypatch.setattr(owner, "_retry_registered_parent_edges_8616", lambda *_args: None)
    assert owner._retry_registered_invocation_premise_8616(
        project, artifact.function_addr, target.addr, artifact, boundary, None,
        source, resolution, retry_boot=retry_boot,
    ) is None
    assert selected == [frozenset({early.addr})]

@pytest.mark.parametrize("resolve", (False, True))
def test_raw_boot_demands_each_prior_call_only_after_reaching_it(
    monkeypatch: pytest.MonkeyPatch, resolve: bool,
) -> None:
    """A missing first callee cannot spend the proof budget on the second call."""
    project, boundary, _, boot = _prefix_world(second_call=True, returns=resolve)
    source = _install(monkeypatch, project, boundary, boot)
    selected = []
    collect = owner.collect_entry_domain_call_preservations_8616

    def observe(project_arg, artifact, boundary_arg, **kwargs):
        if artifact.function_addr == HEAD:
            selected.append(kwargs["selected_callsites"])
        return collect(project_arg, artifact, boundary_arg, **kwargs)

    monkeypatch.setattr(owner, "collect_entry_domain_call_preservations_8616", observe)
    premise = owner._raw_boot_invocation_premise_8616(
        project, HEAD, CALLSITE, source, owner._PremiseResolution8616(),
    )
    assert premise is not None
    assert premise.complete == resolve
    expected = [frozenset((PREFIX_CALL,))]
    if resolve:
        expected.append(frozenset((PREFIX_CALL + 3,)))
    assert selected == expected


def test_raw_boot_read_pool_refuses_corrupted_peer(monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing registry entry cannot excuse a failed consulted CALL record."""
    from dataclasses import replace

    from inertia.ir.real16_invocation_domain import same_real16_entry_scope_8616

    project, boundary, _raw, boot = _prefix_world()
    source = _install(monkeypatch, project, boundary, boot)
    premise = owner._registered_invocation_premise_8616(
        project, HEAD, CALLSITE, source, owner._PremiseResolution8616()
    )
    assert premise is not None and premise.complete and premise.coverage is None
    first, *rest = premise.entry_call_preservations
    assert first.failure is None
    peer = replace(premise, entry_call_preservations=(first, *rest))
    assert same_real16_entry_scope_8616(premise, peer)
    broken = replace(first, failure=owner.EntryDomainCallPreservationFailure8616.CALLEE_INCOMPLETE)
    changed = replace(premise, entry_call_preservations=(broken, *rest))
    assert not changed.complete
    assert not same_real16_entry_scope_8616(premise, changed)



@pytest.fixture
def _intercept_call_spies(request: pytest.FixtureRequest) -> Iterator[None]:
    """Keep the call-chain instrumentation and its fixtures on matching owners."""
    from tests.ir.source_module import install_call_spies

    with pytest.MonkeyPatch.context() as patch:
        install_call_spies(patch, request.module)
        yield


@pytest.mark.parametrize("work", [True, False])
def test_prefix_retry_preserves_exhausted_census(monkeypatch: pytest.MonkeyPatch, work: bool) -> None:
    """An exhausted nested proof must retain the requesting call and the resource failure."""
    from inertia.ir import real16_boot_return
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    project, boundary, _raw, boot = _prefix_world()
    source = _install(monkeypatch, project, boundary, boot)
    with declared_entry_dependency_traversal_scope_8616() as traversal:
        def exhaust(*_args: object) -> None:
            if work:
                traversal.census_work_units = traversal.census_work_limit + 1
            else:
                traversal.census_deadline = 0.0

        monkeypatch.setattr(real16_boot_return, "boot_return_record_8616", exhaust)
        result = owner._raw_boot_invocation_premise_8616(
            project, HEAD, CALLSITE, source, owner._PremiseResolution8616(),
        )
        assert result is not None and not result.complete
        expected = (Real16InvocationFailure8616.CENSUS_WORK_EXCEEDED if work
                    else Real16InvocationFailure8616.CENSUS_DEADLINE_EXCEEDED)
        assert result.failure is expected
        assert result.refusal_site is not None and result.refusal_site.instruction_addr == PREFIX_CALL


def test_raw_binding_constructs_once_and_rejects_changed_input(monkeypatch: pytest.MonkeyPatch) -> None:
    """A native CALL must share the first current proof and reject a changed prefix."""
    from typing import cast

    from inertia.ir import real16_boot_return as binding
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    project, boundary, body, boot = _prefix_world()
    source = _install(monkeypatch, project, boundary, boot)
    resolver = _resolver(project)
    with declared_entry_dependency_traversal_scope_8616() as baseline:
        ordinary = prove_real16_raw_boot_invocation_domain_8616(
            project, RawBootEntrySurface8616(body, boundary), PREFIX_CALL,
            boot=source.boot, boot_recompute=source.boot_recompute,
        )
        assert ordinary.failure is None
        initial = baseline.census_work_units
        assert ordinary.complete
        replayed = baseline.census_work_units
    assert initial < replayed
    request = binding.RawBootCallRequest8616(source, PREFIX_CALL, ())
    with declared_entry_dependency_traversal_scope_8616() as traversal:
        link = binding._descend(project, request, body, boundary, resolver)
        assert link is not None and link.parent.complete
        assert link.parent.callsite_call_state == ordinary.callsite_call_state
        assert traversal.census_work_units < replayed
        block = next(item for item in body.blocks if item.addr == PREFIX_CALL)
        assert request.construct(project, block, cast(RawBootEntrySurface8616, link), PREFIX_CALLEE) is None
        project.loader.memory.store(HEAD, b"\x90")
        assert binding._derive(project, link, PREFIX_CALLEE, ()) is None
    with declared_entry_dependency_traversal_scope_8616():
        assert not link.parent.complete
        assert binding._descend(project, request, body, boundary, resolver) is None


@pytest.mark.parametrize("corrupt", [False, True])
def test_raw_chain_seed_rechecks_each_binding(monkeypatch: pytest.MonkeyPatch, corrupt: bool) -> None:
    """A shared parent proof cannot authorize another link's altered native target."""
    from dataclasses import replace

    from inertia.ir import real16_boot_return as binding
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    project, boundary, body, boot = _prefix_world()
    source = _install(monkeypatch, project, boundary, boot)
    request = binding.RawBootCallRequest8616(source, PREFIX_CALL, ())
    with declared_entry_dependency_traversal_scope_8616() as traversal:
        link = binding._descend(project, request, body, boundary, _resolver(project))
        assert link is not None and link.entry_binding is not None
        assert id(link.parent) in traversal.chain_parent_replays
        assert binding._derive(project, link, PREFIX_CALLEE, ()) is not None
        assert id(link.parent) in traversal.chain_parent_replays
        if corrupt:
            changed = replace(link.entry_binding, target_addr=PREFIX_CALLEE + 1)
            link = replace(link, entry_binding=changed)
        repeated = binding._derive(project, link, PREFIX_CALLEE, ())
        assert (repeated is None) == corrupt


@pytest.mark.parametrize("changed_before_use", [False, True])
def test_raw_caller_withdraws_cached_verdict_after_prior_return_changes(
    monkeypatch: pytest.MonkeyPatch, changed_before_use: bool,
) -> None:
    """A changed RET in an earlier callee invalidates the caller inside one traversal."""
    from inertia.ir import real16_boot_return as binding
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    project, boundary, body, boot = _prefix_world()
    source = _install(monkeypatch, project, boundary, boot)
    resolver = _resolver(project)
    with declared_entry_dependency_traversal_scope_8616() as traversal:
        records = owner.collect_entry_domain_call_preservations_8616(
            project, body, boundary, direct_target_resolver=resolver,
            selected_callsites=frozenset((PREFIX_CALL,)),
        )
        assert isinstance(records, tuple) and len(records) == 1
        record = records[0]
        assert isinstance(record, owner.EntryDomainCallPreservation8616)
        assert record.complete
        request = binding.RawBootCallRequest8616(source, CALLSITE, (record,))
        link = binding._descend(project, request, body, boundary, resolver)
        assert link is not None and link.parent.complete
        if changed_before_use:
            project.loader.memory.store(PREFIX_CALLEE, b"\xf4")
            assert binding._derive(project, link, 0x1080, ()) is None
            assert not link.parent.complete
            return
        child = binding._derive(project, link, 0x1080, ())
        assert child is not None and child.complete
        work = traversal.census_work_units
        assert link.parent.complete and traversal.census_work_units == work

        project.loader.memory.store(PREFIX_CALLEE, b"\xf4")
        assert not link.parent.complete
        assert not child.complete
        assert not record.complete
        assert binding._derive(project, link, 0x1080, ()) is None


def test_fresh_raw_caller_reuses_previous_leaf_after_native_recheck(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unchanged earlier RET permits reuse only within the construction traversal."""
    from inertia.ir import real16_boot_return as binding
    from inertia.ir.real16_invocation_domain import _chain_link_seed_8616
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    project, boundary, body, boot = _prefix_world()
    source = _install(monkeypatch, project, boundary, boot)
    resolver = _resolver(project)
    with declared_entry_dependency_traversal_scope_8616() as traversal:
        records = owner.collect_entry_domain_call_preservations_8616(
            project, body, boundary, direct_target_resolver=resolver,
            selected_callsites=frozenset((PREFIX_CALL,)),
        )
        assert isinstance(records, tuple) and len(records) == 1
        record = records[0]
        assert isinstance(record, owner.EntryDomainCallPreservation8616)
        request = binding.RawBootCallRequest8616(source, CALLSITE, (record,))
        link = binding._descend(project, request, body, boundary, resolver)
        assert link is not None
        before = traversal.census_work_units
        seed = _chain_link_seed_8616(project, link.callee_artifact, link.callee_boundary, link, 0)
        assert isinstance(seed, tuple)
        assert traversal.census_work_units == before
    with declared_entry_dependency_traversal_scope_8616() as replay:
        current = _chain_link_seed_8616(project, link.callee_artifact, link.callee_boundary, link, 0)
        assert isinstance(current, tuple)
        assert current[0] == seed[0]
        assert current[1].known == seed[1].known
        assert current[1].unknown == seed[1].unknown
        assert current[2] == seed[2]
        assert replay.census_work_units > 0
