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
from dataclasses import FrozenInstanceError, replace
from types import ModuleType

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
from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr, IRValue, MemSpace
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


def _mz(image: bytes, *, maxalloc: int = 0x20) -> bytes:
    """Build a source-bound MZ with an initialized stack disjoint from code."""
    header = bytearray(32)
    header[:2] = b"MZ"
    values = {2: (32 + len(image)) % 512, 4: (32 + len(image) + 511) // 512,
              8: 2, 10: 0x10, 12: maxalloc, 14: 0x10, 16: 0x100, 24: 0x1c}
    for offset, value in values.items():
        header[offset:offset + 2] = value.to_bytes(2, "little")
    return bytes(header) + image


def _recompute(boot: object) -> object:
    """Reconstruct source authority without borrowing its derived entry."""
    return program_from_mz_bytes(boot.source, boot.environment, code_ranges=boot.image.code_ranges)


def _prefix_world(
    *, second_call: bool = False, returns: bool = True, nested: bool = False, joined: bool = False,
    callee_code: bytes | None = None, services: bool = False, resize: bool = False, child_code: bytes | None = None,
    authenticated_memory: bool = False, earlier_leaf: bytes = b"", early_exit: bytes = b"",
) -> tuple:
    """Retain genuine bytes, frontend census and raw native IR.

    ``eb 1e`` at the head jumps to the prior CALL at ``0x1020``; that
    block calls the ``0x1040`` RET leaf and jumps back to the pending
    selector-window block at ``0x1010`` — the callsite — which calls the
    ``0x1080`` RET leaf and returns.
    """
    from tools.dosunit.runtime.real16_program_boot import ProgramEnvironment

    image = bytearray(b"\x90" * 0x81)
    image[:2] = bytes.fromhex("eb1e")
    assert len(earlier_leaf) <= 12 and not (earlier_leaf and (services or resize))
    image[0x14:0x14 + len(earlier_leaf)] = earlier_leaf
    image[0x0F:0x0F + len(early_exit)] = early_exit
    if joined:
        image[:6] = bytes.fromhex("7402 eb00 eb1a")
    if services:
        image[:16] = bytes.fromhex("7402 eb00 b80030 cd21 b80030 cd21 eb10")
    if resize:
        image[9:16] = bytes.fromhex("eb09 9090909090")
        image[0x14:0x20] = bytes.fromhex("b8004a bb4000 cd21 eb02 9090")
    image[0x10:0x14] = bytes.fromhex("e86d00c3")
    prefix = bytes.fromhex("e81d00 e81a00 ebe8" if second_call else "e81d00 ebeb")
    image[0x20:0x20 + len(prefix)] = prefix
    base = 0x1100 if resize else HEAD
    head_end = base + 0x20 + len(prefix)
    image[0x40] = 0xC3 if returns else 0xF4
    if not returns:
        # A resumed HLT must not fall through the padding into the unrelated RET at base + 0x80.
        image[0x41:0x43] = bytes.fromhex("ebfd")
    if nested:
        image[0x40:0x45] = bytes.fromhex("90e83c00c3")
    if callee_code is not None:
        assert 0 < len(callee_code) <= 0x40 and not nested and returns
        image[0x40:0x40 + len(callee_code)] = callee_code
    image[0x80] = 0xC3
    if child_code:
        image[0x80:] = child_code + bytes(32)
    environment = ProgramEnvironment(
        psp_segment=0xF0, allocation=bytes(0x300),
        registers=tuple(
            (name, 0)
            for name in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eflags")
        ),
        fs=0, gs=0,
    )
    if services or authenticated_memory:
        from tests.ir.test_x86_16_declared_interrupt_boundary import _environment

        environment = replace(_environment(), psp_segment=0xF0, allocation=bytes(0x300))
    if resize:
        from tests.ir.test_x86_16_declared_resize_boundary import _environment as resize_environment

        environment = resize_environment()
    boot = program_from_mz_bytes(
        _mz(bytes(image), maxalloc=0xFFFF if resize else 0x20),
        environment,
        code_ranges=(
            LinearRange(base, head_end - base),
            LinearRange(base + 0x40, len(callee_code) if callee_code else (5 if nested else 1)),
            LinearRange(base + 0x80, len(child_code) if child_code else 1),
        ),
    )
    arch = Arch86_16()
    arch.bits = 32
    project = angr.Project(
        io.BytesIO(boot.image.chunks[0][1]),
        main_opts={
            "backend": "blob",
            "arch": arch,
            "base_addr": base,
            "entry_point": base,
        },
        auto_load_libs=False,
    )
    boundary = exact_function_range_boundary_8616(project, base, head_end)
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
    monkeypatch: pytest.MonkeyPatch, project: object, boundary: object, boot: object, *, base: int = HEAD, nested_end: int | None = None,
) -> owner.Real16InvocationSource8616:
    """Install the typed source and bind the exact boot-boundary seam."""
    index = build_boundary_direct_callsite_index_8616(
        boundary, direct_target_resolver=_resolver(project)
    )
    if nested_end is not None:
        from inertia.frontend.x86_16.frontend_direct_callsite_index import (
            _boundary_instruction_address_8616,
            build_decoded_direct_callsite_index_8616,
        )

        nested = exact_function_range_boundary_8616(project, base + 0x40, nested_end)
        inner = build_boundary_direct_callsite_index_8616(nested, direct_target_resolver=_resolver(project), retain=False)
        index = build_decoded_direct_callsite_index_8616(
            index.caller_censuses + inner.caller_censuses, direct_target_resolver=_resolver(project),
            instruction_address_resolver=_boundary_instruction_address_8616,
        )
    source = owner.Real16InvocationSource8616(boot, _recompute, index)
    owner.install_real16_invocation_source_8616(project, source)
    original = owner._exact_boundary_for_8616
    monkeypatch.setattr(
        owner,
        "_exact_boundary_for_8616",
        lambda current, head: boundary
        if current is project and head == base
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


@pytest.fixture
def linear_boot_body() -> IRFunctionArtifact:
    """A whole instruction prefix and one ordinary CALL before the query."""
    call = IRInstr("CALL", None, (IRValue(MemSpace.CONST, const=0x2000, size=2),), addr=0x1012)
    query = IRInstr("CALL", None, (IRValue(MemSpace.CONST, const=0x2100, size=2),), addr=0x1020)
    return IRFunctionArtifact(0x1000, (
        IRBlock(0x1000, (IRInstr("MOV", None, (), addr=0x1000),), successor_addrs=(0x1010,)),
        IRBlock(0x1010, (IRInstr("MOV", None, (), addr=0x1010), call), successor_addrs=(0x1015,)),
        IRBlock(0x1015, (IRInstr("MOV", None, (), addr=0x1015),), successor_addrs=(0x1020,)),
        IRBlock(0x1020, (query,)),
    ))


@pytest.mark.parametrize("suffix_call", [False, True])
def test_linear_boot_split_binds_the_first_native_call(
    linear_boot_body: IRFunctionArtifact, suffix_call: bool,
) -> None:
    from inertia.ir.real16_boot_return import BootCallCensus8616

    if suffix_call:
        head, tail, continuation, query = linear_boot_body.blocks
        call = replace(tail.instrs[-1], addr=0x1015)
        linear_boot_body = replace(linear_boot_body, blocks=(
            head, tail, replace(continuation, instrs=(call,)), query,
        ))
    scope = frozenset(block.addr for block in linear_boot_body.blocks)
    census = BootCallCensus8616(0x1020)
    for block in linear_boot_body.blocks:
        assert census.bind_block(block) == {row.addr for row in block.instrs}
    split = census.split(linear_boot_body, scope, 0x1012)

    assert split is not None
    assert split.prefix == frozenset({0x1000, 0x1010})
    assert split.tail == 0x1010
    assert split.continuation == 0x1015
    assert census.work_units(linear_boot_body) == (14 if suffix_call else 13)
    with pytest.raises(FrozenInstanceError):
        split.tail = 0x1015


def _bound_boot_call_census(body, scope, target):
    from inertia.ir.real16_boot_return import BootCallCensus8616

    census = BootCallCensus8616(target)
    for block in body.blocks:
        if block.addr in scope:
            census.bind_block(block)
    return census


@pytest.mark.parametrize("fault", [
    "reentry", "fork", "missing_target", "wrong_target", "duplicate_site", "another_prior_call",
    "self_loop", "no_suffix",
])
def test_linear_boot_split_refuses_nonunique_or_non_linear_prefix(
    linear_boot_body: IRFunctionArtifact, fault: str,
) -> None:
    head, tail, continuation, query = linear_boot_body.blocks
    target = 0x1020
    scope = frozenset(block.addr for block in linear_boot_body.blocks)
    if fault == "reentry":
        continuation = replace(continuation, successor_addrs=(0x1020, 0x1010))
    elif fault == "fork":
        head = replace(head, successor_addrs=(0x1010, 0x1015))
    elif fault == "missing_target":
        target = 0x1021
    elif fault == "wrong_target":
        query = replace(query, instrs=(IRInstr("MOV", None, (), addr=0x1020),))
    elif fault == "duplicate_site":
        tail = replace(tail, instrs=(*tail.instrs, tail.instrs[-1]))
    elif fault == "another_prior_call":
        head = replace(head, instrs=(replace(tail.instrs[-1], addr=0x1000),))
    elif fault == "self_loop":
        tail = replace(tail, successor_addrs=(0x1010,))
    elif fault == "no_suffix":
        scope = frozenset({0x1000, 0x1010})
    body = replace(linear_boot_body, blocks=(head, tail, continuation, query))
    census = _bound_boot_call_census(body, scope, target)

    assert census.split(body, scope, 0x1012) is None


def test_boot_call_census_refuses_a_prior_noncall_at_query_address(
    linear_boot_body: IRFunctionArtifact,
) -> None:
    head, *rest = linear_boot_body.blocks
    head = replace(head, instrs=(*head.instrs, IRInstr("MOV", None, (), addr=0x1020)))
    body = replace(linear_boot_body, blocks=(head, *rest))
    scope = frozenset(block.addr for block in body.blocks)
    census = _bound_boot_call_census(body, scope, 0x1020)

    assert census.split(body, scope, 0x1012) is None


@pytest.mark.parametrize("fault", ["unbound", "equal_replacement"])
def test_boot_call_census_requires_each_exact_scoped_block(
    linear_boot_body: IRFunctionArtifact, fault: str,
) -> None:
    from inertia.ir.real16_boot_return import BootCallCensus8616

    census = BootCallCensus8616(0x1020)
    head, tail, continuation, query = linear_boot_body.blocks
    for block in (head, tail, query):
        census.bind_block(block)
    if fault == "equal_replacement":
        census.bind_block(replace(continuation))
    scope = frozenset(block.addr for block in linear_boot_body.blocks)

    assert census.split(linear_boot_body, scope, 0x1012) is None


def test_boot_call_census_scans_rows_once_and_charges_only_retained_rows(
    linear_boot_body: IRFunctionArtifact,
) -> None:
    from inertia.ir.real16_boot_return import BootCallCensus8616

    visits: list[int | None] = []

    class CountedRows(tuple):
        def __iter__(self):
            for instruction in super().__iter__():
                visits.append(instruction.addr)
                yield instruction

    head, *rest = linear_boot_body.blocks
    extra_addrs = tuple(range(0x1001, 0x1010))
    rows = CountedRows((*head.instrs, *(IRInstr("MOV", None, (), addr=addr) for addr in extra_addrs)))
    body = replace(linear_boot_body, blocks=(replace(head, instrs=rows), *rest))
    census = BootCallCensus8616(0x1020)
    assert census.bind_block(body.blocks[0]) == {head.addr, *extra_addrs}
    for block in rest:
        census.bind_block(block)
    assert visits == [head.addr, *extra_addrs]

    scope = frozenset(block.addr for block in body.blocks)
    assert census.work_units(body) == 13
    assert census.split(body, scope, 0x1012) is not None
    assert visits == [head.addr, *extra_addrs]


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



def test_temporary_domain_does_not_escape_into_boot_return() -> None:
    """Lazy boot imports must retain their canonical class and derivation owners."""
    from tests.ir.source_module import install_source_module

    with pytest.MonkeyPatch.context() as patch:
        temporary = install_source_module(patch, domain.__name__)
        from inertia.ir import real16_boot_return as boot
        from inertia.ir import scoped_function_ir_view as scoped_view

        assert temporary is not domain
    assert scoped_view.Real16InvocationDomain8616 is domain.Real16InvocationDomain8616
    assert boot.Real16CallInvocation8616 is domain.Real16CallInvocation8616
    assert boot.Real16CallChainLink8616 is domain.Real16CallChainLink8616
    assert boot._derive_invocation_domain_8616 is domain._derive_invocation_domain_8616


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


def test_boot_prefix_preparation_requires_a_linear_prior_call() -> None:
    """A branch, cycle or target before the candidate prevents eager work."""
    from inertia.ir.real16_boot_return import first_linear_call_8616

    prior = IRBlock(0x1020, (IRInstr("CALL", None, (), addr=0x1020),), successor_addrs=(0x1010,))
    target = IRBlock(0x1010, (IRInstr("CALL", None, (), addr=0x1010),))
    for successors, expected in (
        ((0x1020,), 0x1020), ((0x1010,), None), ((0x1020, 0x1010), None), ((0x1000,), None),
    ):
        head = IRBlock(0x1000, (), successor_addrs=successors)
        body = IRFunctionArtifact(0x1000, (head, target, prior))
        assert first_linear_call_8616(body, 0x1010) == expected


@pytest.mark.parametrize(("shape", "expected"), [
    ("linear", (0x1012, 0x1015)),
    ("optional", (0x1012,)),
    ("query_only", (0x1012,)),
    ("interrupt", (0x1012,)),
    ("duplicate", (0x1012,)),
    ("failed_prior", (0x1012,)),
    ("diamond", (0x1012,)),
    ("early_optional", (0x1012,)),
    ("ambiguous", ()),
    ("bypass", ()),
])
def test_prepare_boot_prefix_demands_only_proven_preceding_calls(
    monkeypatch: pytest.MonkeyPatch, linear_boot_body: IRFunctionArtifact,
    shape: str, expected: tuple[int, ...],
) -> None:
    from dataclasses import dataclass
    from types import SimpleNamespace

    from inertia.frontend.x86_16.interrupt_contract import interrupt_core_addr_8616
    from inertia.ir import real16_boot_return

    @dataclass(frozen=True)
    class Receipt:
        callsite_addr: int
        failure: Real16InvocationFailure8616 | None = None

    head, tail, continuation, query = linear_boot_body.blocks
    second = replace(tail.instrs[-1], addr=continuation.addr)
    if shape == "optional":
        tail = replace(tail, successor_addrs=(continuation.addr, query.addr))
    if shape == "interrupt":
        second = replace(second, args=(IRValue(MemSpace.CONST, const=interrupt_core_addr_8616(0x1A), size=2),))
    continuations = {
        "query_only": continuation.instrs,
        "duplicate": (second, second),
    }
    continuation = replace(continuation, instrs=continuations.get(shape, (second,)))
    prefix = (head,)
    if shape in ("diamond", "early_optional", "ambiguous", "bypass"):
        arm = IRBlock(0x1005, (replace(head.instrs[0], addr=0x1005),), successor_addrs=(tail.addr,))
        if shape == "early_optional":
            arm = replace(arm, instrs=(replace(second, addr=arm.addr),))
        if shape == "ambiguous":
            arm = replace(arm, instrs=(second,))
        if shape == "bypass":
            arm = replace(arm, successor_addrs=(query.addr,))
        prefix = (replace(head, successor_addrs=(tail.addr, arm.addr)), arm)
    body = replace(linear_boot_body, blocks=(*prefix, tail, continuation, query))

    source = SimpleNamespace(boot=object())
    boundary = object()
    project = object()
    environment = object()
    first_failure = Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN if shape == "failed_prior" else None
    receipts = {0x1012: Receipt(0x1012, first_failure), 0x1015: Receipt(0x1015)}
    demands = []

    def request(actual_project, actual_source, actual_body, actual_boundary, site, prior):
        assert (actual_project, actual_source, actual_body, actual_boundary) == (project, source, body, boundary)
        demands.append((site, prior))
        return receipts[site]

    monkeypatch.setattr(real16_boot_return, "_invocation_boot_evidence_8616",
                        lambda _boot: SimpleNamespace(environment=environment, entry_linear=head.addr))
    monkeypatch.setattr(real16_boot_return, "startup_policy", lambda outer: object() if outer is environment else None)
    monkeypatch.setattr(real16_boot_return, "boot_return_record_8616", request)
    monkeypatch.setattr(real16_boot_return, "_has_return_candidate_8616", lambda *_: False)

    prepared = real16_boot_return.prepare_boot_prefix_8616(project, source, body, boundary, query.addr)

    assert demands == [(site, tuple(receipts[earlier] for earlier in expected[:index]))
                       for index, site in enumerate(expected)]
    assert prepared == (() if first_failure is not None else tuple(receipts[site] for site in expected))


@pytest.mark.parametrize("changed", [PREFIX_CALL + 1, 0x1042])
def test_nested_raw_entry_replays_the_call_without_a_redundant_head(monkeypatch, changed):
    """A raw parent already roots the complete prefix to a nested near call."""
    from inertia.ir import real16_boot_return as returns
    from inertia.ir.real16_invocation_domain import observe_invocation_censuses_8616

    project, boundary, raw, boot = _prefix_world(nested=True)
    source = _install(monkeypatch, project, boundary, boot)
    resolver = _resolver(project)
    link = returns._descend(
        project, returns.RawBootCallRequest8616(source, PREFIX_CALL, ()), raw, boundary, resolver,
    )
    assert link is not None
    with observe_invocation_censuses_8616() as rows:
        record = returns._child_record(project, link, 0x1041, resolver, ())
    assert record is not None
    sites = [(row.function_addr, row.callsite_addr) for row in rows]
    assert (0x1040, 0x1041) in sites
    assert rows[0].caller_edge is None
    child = rows[sites.index((0x1080, 0x1080))]
    assert child.caller_edge == (0x1040, 0x1041)
    assert (0x1040, 0x1040) not in sites
    assert sites[:sites.index((0x1040, 0x1041))] == [(HEAD, PREFIX_CALL)]
    assert sites.count((0x1040, 0x1041)) == sites.count((0x1080, 0x1080)), sites
    with observe_invocation_censuses_8616() as consumption:
        assert record.complete_for(record.required_scope)
    replayed = [(row.function_addr, row.callsite_addr) for row in consumption]
    assert replayed.count((0x1040, 0x1041)) == replayed.count((0x1080, 0x1080)) == 1, replayed
    project.loader.memory.store(changed, b"\x3b")
    assert not record.complete_for(record.required_scope)
    assert returns._child_record(project, link, 0x1041, resolver, ()) is None


@pytest.mark.parametrize("in_flight", [True, False], ids=["cyclic", "idle"])
def test_boot_return_record_skips_the_proof_of_an_in_flight_callee(
    monkeypatch: pytest.MonkeyPatch, in_flight: bool,
) -> None:
    """A callee the closure owner holds in flight can never yield its return record.

    The record is finally collected through the callee's own effect closure,
    and the closure owner refuses a callee already in flight in the active
    resolution as a cyclic revisit. That holder encloses the whole request,
    so proving the return first only spends shared work on a certain refusal.
    An idle callee still reaches the native binding and the proof.
    """
    from inertia.ir import real16_boot_return as returns

    project, boundary, raw, boot = _prefix_world(nested=True)
    source = _install(monkeypatch, project, boundary, boot)
    resolver = _resolver(project)
    descended: list[int] = []
    original = returns._descend

    def descend(current, request, body, call_boundary, target_resolver):
        descended.append(request.callsite_addr)
        return original(current, request, body, call_boundary, target_resolver)

    monkeypatch.setattr(returns, "_descend", descend)
    # The synthetic MZ carries no DOS startup contract; the boot evidence and
    # the native census stay real.
    monkeypatch.setattr(returns, "startup_policy", lambda outer: object())
    resolution = owner._CalleeResolution8616(resolver=resolver)
    resolution.in_flight = frozenset((PREFIX_CALLEE,)) if in_flight else frozenset()
    monkeypatch.setattr(project, "_inertia_entry_domain_call_resolution_8616", resolution, raising=False)
    record = returns.boot_return_record_8616(project, source, raw, boundary, PREFIX_CALL, ())
    if in_flight:
        assert record is None
        assert descended == []
        return
    assert descended == [PREFIX_CALL]
    assert record is not None and record.failure is None, record


def _record_spy(monkeypatch: pytest.MonkeyPatch) -> tuple[ModuleType, list[int], tuple]:
    """Bind a fixture world whose nested return proof counts its native descents."""
    from inertia.ir import real16_boot_return as returns

    project, boundary, raw, boot = _prefix_world(nested=True)
    source = _install(monkeypatch, project, boundary, boot)
    monkeypatch.setattr(returns, "startup_policy", lambda outer: object())
    descended: list[int] = []
    original = returns._descend

    def descend(current, request, body, call_boundary, target_resolver):
        descended.append(request.callsite_addr)
        return original(current, request, body, call_boundary, target_resolver)

    monkeypatch.setattr(returns, "_descend", descend)
    return returns, descended, (project, source, raw, boundary, PREFIX_CALL, ())


def test_boot_return_record_settles_once_per_traversal(monkeypatch: pytest.MonkeyPatch) -> None:
    """An identical request recalls its complete record inside one traversal only."""
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    returns, descended, request = _record_spy(monkeypatch)
    with declared_entry_dependency_traversal_scope_8616() as traversal:
        first = returns.boot_return_record_8616(*request)
        assert first is not None and first.failure is None
        settled = traversal.census_work_units
        assert returns.boot_return_record_8616(*request) is first
        assert descended == [PREFIX_CALL]
        assert traversal.census_work_units == settled
        # Another prior pool is another request and derives its own record.
        returns.boot_return_record_8616(project=request[0], source=request[1], body=request[2],
                                        boundary=request[3], site=PREFIX_CALL, prior=(first,))
        assert descended == [PREFIX_CALL, PREFIX_CALL]
    with declared_entry_dependency_traversal_scope_8616():
        again = returns.boot_return_record_8616(*request)
    assert again is not None and again.failure is None and again is not first
    assert descended == [PREFIX_CALL, PREFIX_CALL, PREFIX_CALL]


@pytest.mark.parametrize("changed", ["callee", "caller"])
def test_settled_boot_return_record_is_withdrawn_by_a_changed_byte(
    monkeypatch: pytest.MonkeyPatch, changed: str,
) -> None:
    """A record whose linked bytes changed is never recalled inside the same traversal."""
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    returns, descended, request = _record_spy(monkeypatch)
    with declared_entry_dependency_traversal_scope_8616() as traversal:
        first = returns.boot_return_record_8616(*request)
        assert first is not None and first.failure is None
        project = request[0]
        project.loader.memory.store(PREFIX_CALLEE if changed == "callee" else HEAD, b"\xf4")
        again = returns.boot_return_record_8616(*request)
        assert again is not first
        assert descended == [PREFIX_CALL, PREFIX_CALL]
        assert not traversal.boot_return_records
        if changed == "callee":
            # The RET of the callee is gone: the ordinary proof refuses.
            assert again is None


def test_prepare_boot_prefix_extends_join_through_known_single_returns(monkeypatch):
    """A later mandatory CALL after a join still needs a unique native return candidate."""
    from inertia.ir import real16_boot_return as returns_owner

    project, boundary, body, boot = _prefix_world(second_call=True, joined=True)
    source = _install(monkeypatch, project, boundary, boot)
    monkeypatch.setattr(returns_owner, "startup_policy", lambda _environment: object())
    assert returns_owner.first_linear_call_8616(body, CALLSITE) is None
    prepared = returns_owner.prepare_boot_prefix_8616(project, source, body, boundary, CALLSITE)
    assert tuple(record.callsite_addr for record in prepared) == (PREFIX_CALL, PREFIX_CALL + 3)


@pytest.mark.parametrize("returns", [True, False])
def test_prepare_boot_prefix_checks_live_return_inventory(monkeypatch, returns):
    """A missing callsite or a HLT leaf must not trigger speculative prefix expansion."""
    from inertia.ir import real16_boot_return as returns_owner

    project, boundary, _, boot = _prefix_world(returns=returns, joined=True)
    source = _install(monkeypatch, project, boundary, boot)
    assert returns_owner._has_return_candidate_8616(project, source, boundary, PREFIX_CALL) is returns
    assert not returns_owner._has_return_candidate_8616(project, source, boundary, PREFIX_CALL + 1)


@pytest.mark.parametrize(("code", "scheduled"), [
    ("8f060002 ff260002", True),   # POP DS:[200h], JMP DS:[200h]
    ("8f060002 f4", True),         # Demand is not a return proof.
    ("668f060002 f4", False),      # Operand-size override.
    ("8f07 f4", False),            # Register-relative destination.
    ("58 f4", False),              # POP AX.
    ("f4", False),
])
def test_unindexed_spill_demand_is_only_a_request(monkeypatch, code, scheduled):
    """A direct word spill can request proof without granting any return facts."""
    from inertia.ir import real16_boot_return as returns_owner

    project, boundary, body, boot = _prefix_world(joined=True, callee_code=bytes.fromhex(code))
    source = _install(monkeypatch, project, boundary, boot)
    monkeypatch.setattr(owner, "_exact_boundary_for_8616", lambda p, head: boundary if head == HEAD else None)
    assert returns_owner._has_return_candidate_8616(project, source, boundary, PREFIX_CALL) is scheduled
    if code == "8f060002 f4":
        assert returns_owner.boot_return_record_8616(project, source, body, boundary, PREFIX_CALL, ()) is None


@pytest.mark.parametrize(("mutation", "chained"), [
    (None, True), (None, False), ("receipts", True), ("stores", True),
    ("input", True), ("bytes", True), ("ledger", True), ("frame", True),
])
def test_joined_service_prefix(monkeypatch, mutation, chained):
    """Reuse unchanged version evidence only across a proven continuation."""
    _check_service_prefix(monkeypatch, mutation, chained, resize=False)


@pytest.mark.parametrize("mutation", [None, "metadata_before", "metadata_after", "request_ax", "carry", "frame_linear", "dosbox_writes"])
def test_resize_service_prefix(monkeypatch, mutation):
    """Prove a version query followed by an INT 21h resize only with exact MCB evidence."""
    _check_service_prefix(monkeypatch, mutation, True, resize=True)


def _check_service_prefix(monkeypatch, mutation, chained, *, resize):
    """Record two declared service requests in native order before a mandatory CALL."""
    from inertia.ir import real16_invocation_domain as census
    from inertia.ir.native_import_surface_cache import native_import_request_8616
    from inertia.ir.real16_boot_entry_link import RawBootEntrySurface8616
    from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616
    from tests.ir.test_real16_prefix_capture_core import _install_high_capture_advice
    from tools.dosunit.runtime.real16_declared_invocation8616 import declared_int21_version_service_8616

    base = 0x1100 if resize else HEAD
    prior_call = base + 0x20
    project, boundary, body, boot = _prefix_world(joined=True, services=True, resize=resize, second_call=chained)
    services = tuple(declared_int21_version_service_8616(
        boot.environment, caller_addr=base, callsite_addr=base + offset,
    ) for offset in (7, 12))
    if resize:
        from tools.dosunit.runtime.real16_declared_invocation8616 import declared_int21_resize_service_8616

        services = (services[0], declared_int21_resize_service_8616(
            boot.environment, caller_addr=base, callsite_addr=base + 0x1A,
        ))
    _install_high_capture_advice(monkeypatch)
    source = replace(_install(monkeypatch, project, boundary, boot, base=base), declared_services=services)
    owner.install_real16_invocation_source_8616(project, source)
    records = owner.collect_entry_domain_call_preservations_8616(
        project, body, boundary, direct_target_resolver=_resolver(project), selected_callsites=frozenset((prior_call,)),
    )
    assert len(records) == 1 and records[0].failure is None
    with native_import_request_8616(), segment_call_dependency_traversal_scope_8616() as traversal:
        domain = census.prove_real16_raw_boot_invocation_domain_8616(
            project, RawBootEntrySurface8616(body, boundary), prior_call,
            boot=boot, boot_recompute=_recompute, declared_services=services,
        )
        assert domain.complete, domain.failure
        assert tuple(r.callsite_addr for r in domain.service_consumptions) == (base + 7, base + (0x1A if resize else 12))
        if resize:
            from tests.ir.test_x86_16_declared_resize_boundary import _mcb

            assert domain.service_consumptions[1].metadata_before == _mcb()
            assert domain.service_consumptions[1].metadata_after == _mcb(size=0x40)
        assert id(domain) in traversal.invocation_prefixes
        data = traversal.invocation_prefixes[id(domain)]
        object.__setattr__(data, "simulation_work", 100000)
        services = _vary_prefix_evidence(project, data, services, mutation, resize)
        surface = RawBootEntrySurface8616(body, boundary)

        def run():
            return census.prove_real16_raw_boot_invocation_domain_8616(
                project, surface, prior_call + 3 if chained else CALLSITE,
                boot=boot, boot_recompute=_recompute, declared_services=services, entry_call_preservations=records,
            )

        later = run()
        assert data.context.prefix_consumed is (mutation is None and chained)
    with native_import_request_8616(), segment_call_dependency_traversal_scope_8616():
        fresh = run()
    assert later.failure is fresh.failure
    if mutation in ("bytes", "input"):
        assert not later.complete
    else:
        assert later.complete and fresh.complete
        assert later.service_consumptions == fresh.service_consumptions == domain.service_consumptions
        assert later.callsite_memory == fresh.callsite_memory
        assert later.callsite_call_state == fresh.callsite_call_state
        assert later.infeasible_edges == fresh.infeasible_edges


def _vary_prefix_evidence(project, data, services, mutation, resize):
    """Change one retained fact or live input before the next census."""
    if resize and mutation:
        old = data.context.service_consumptions[1]
        changes = {
            "metadata_before": b"?" + old.metadata_before[1:],
            "metadata_after": b"?" + old.metadata_after[1:],
            "request_ax": old.request_ax + 1,
            "carry": not old.carry,
            "frame_linear": old.frame_linear + 2,
            "dosbox_writes": (),
        }
        data.context.service_consumptions[1] = replace(old, **{mutation: changes[mutation]})
    elif mutation == "receipts":
        data.context.service_consumptions.reverse()
    elif mutation == "frame":
        original = data.context.service_consumptions[0]
        data.context.service_consumptions[0] = replace(original, frame_linear=original.frame_linear + 2)
    elif mutation == "stores":
        data.context.checked_stores += 1
    elif mutation == "input":
        return (replace(services[0], answer_ax=1), services[1])
    elif mutation == "bytes":
        project.loader.memory.store(HEAD + 5, b"\x01")
    elif mutation == "ledger":
        data.context.callsite_memory.apply_write(0x1110, 1, b"*")
    return services


def test_managed_boot_admission_checks_the_fresh_census_once(monkeypatch):
    """Admit only the current request's successful census, then recheck live bytes."""
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    project, boundary, _body, boot = _prefix_world()
    source = _install(monkeypatch, project, boundary, boot)
    with declared_entry_dependency_traversal_scope_8616() as traversal:
        premise = owner._raw_boot_invocation_premise_8616(
            project, HEAD, PREFIX_CALL, source, owner._PremiseResolution8616(),
        )
        assert premise is not None and premise.failure is None
        before = traversal.census_work_units
        assert before > 0 and premise.complete
        assert traversal.census_work_units == before
    with declared_entry_dependency_traversal_scope_8616() as traversal:
        assert premise.complete
        assert traversal.census_work_units > 0
        project.loader.memory.store(HEAD, b"\x90")
        assert not premise.complete


@pytest.mark.parametrize(("amount", "limit", "jump", "proved"), [
    (4, 0, "e1", True), (4, None, "e1", False), (65535, 0, "e1", False), (4, 256, "e1", False), (4, 0, "e2", False),
])
def test_nested_boot_guarded_register_return(monkeypatch, amount, limit, jump, proved):
    """Require the transported return word and both stack guards before the outer RET."""
    from inertia.ir import real16_boot_return as returns

    caller = bytes.fromhex("c706b001") + (limit or 0).to_bytes(2, "little")
    caller += b"\xb8" + amount.to_bytes(2, "little") + bytes.fromhex("e8340083c404c3")
    child = bytes.fromhex("598bdc2bd8720a3b1eb00172048be3ff" + jump + "c3")
    project, boundary, raw, boot = _prefix_world(callee_code=caller, child_code=child, authenticated_memory=limit is not None)
    source = _install(monkeypatch, project, boundary, boot, nested_end=0x1040 + len(caller))
    resolver = _resolver(project)
    link = returns._descend(
        project, returns.RawBootCallRequest8616(source, PREFIX_CALL, ()), raw, boundary, resolver,
    )
    assert link is not None
    terminal = returns.prove_nested_boot_return_8616(project, link, resolver)
    assert (terminal is not None and terminal.complete) is proved
    if proved:
        project.loader.memory.store(0x1090, b"\xe2")
        assert not terminal.complete


@pytest.mark.parametrize("supply_return", [False, True])
def test_queried_loop_call_requires_a_return_on_the_backedge(monkeypatch, supply_return):
    """Reaching the first CALL does not authorize an invented state at the next iteration."""
    from inertia.ir import real16_boot_return as returns
    from inertia.ir.real16_invocation_domain import Real16InvocationFailure8616, observe_invocation_censuses_8616

    # BP-framed counter, increment at 104d, conditional CALL at 1056, backedge to the increment.
    caller = bytes.fromhex("55 8bec 83ec04 c746fc0000 eb03 ff46fc 837efc0c 7d05 e82700 ebf2 8be5 5d c3")
    project, boundary, raw, boot = _prefix_world(callee_code=caller, authenticated_memory=True)
    source = _install(monkeypatch, project, boundary, boot, nested_end=0x1040 + len(caller))
    resolver = _resolver(project)
    link = returns._descend(
        project, returns.RawBootCallRequest8616(source, PREFIX_CALL, ()), raw, boundary, resolver,
    )
    assert link is not None
    records = ()
    if supply_return:
        records = owner.collect_entry_domain_call_preservations_8616(
            project, link.callee_artifact, link.callee_boundary, direct_target_resolver=resolver, universal_only=True,
        )
        assert len(records) == 1 and records[0].failure is None
    with observe_invocation_censuses_8616() as rows:
        prefix = returns._derive(project, link, 0x1056, records)
    if supply_return:
        assert prefix is not None and prefix.complete
        assert dict(prefix.callsite_call_state)["bp"] == 252
    else:
        assert prefix is None
        assert rows[-1].failure is Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
        assert rows[-1].refusal_site.instruction_addr == 0x1056


_STACK_PROBE = bytes.fromhex("598bdc2bd8720a3b1eb60072048be3ffe1ebfe")
# Both programs call the same stack probe. The second overwrites the first
# target before CMP BX,1 and the CS-relative jump through the two words.
_TABLE = bytes.fromhex("94009500")
_DISPATCH = bytes.fromhex("83fb01 7707 d1e3 2effa79800 c3 c3 c3 9090")
_VALID_SWITCH = (b"\x90" * 7 + _DISPATCH + _TABLE).ljust(32, b"\x90") + _STACK_PROBE
_CHANGED_SWITCH = bytes.fromhex("2ec70698000000") + _VALID_SWITCH[7:]
# One arm poisons the next iteration after a successful dispatch.
_LATE_WRITE = (_VALID_SWITCH[:24] + bytes.fromhex("9c009500 2ec70698000000c3")).ljust(48, b"\x90") + _STACK_PROBE


@pytest.mark.parametrize(("offset", "leaf", "early_exit", "helper", "proved"), [
    (-70, "", "", b"", True), (-73, "", "", b"", False),
    (-69, "5853c3", "", b"", False), (-69, "31edc3", "", b"", True),
    (-69, "ebf9", "c3", b"", True), (-69, "ebf9", "f4", b"", False),
    (-69, "31c0e86700c3", "", _STACK_PROBE, True), (-69, "31c0e86600c3", "", _STACK_PROBE, False),
    (-69, "b80200e8660083c402c3", "", _STACK_PROBE, True), (-69, "b80200e86600c3", "", _STACK_PROBE, False),
    (-69, "31c0e88700eb65", "", _VALID_SWITCH, True), (-69, "31c0e88700eb65", "", _CHANGED_SWITCH, False),
    (-69, "31c0e89700eb65", "", _LATE_WRITE, False),
])
def test_backward_loop_call_uses_live_near_frame(monkeypatch, offset, leaf, early_exit, helper, proved):
    """Require a verified probe and restored SP. Recheck live bytes and BP across visits."""
    from inertia.ir import real16_boot_return as returns

    caller = bytes.fromhex("55 8bec 83ec04 c746fc0000 eb03 ff46fc 837efc0c 7d05 e8")
    caller += offset.to_bytes(2, "little", signed=True) + bytes.fromhex("ebf2 8be5 5d c3")
    project, boundary, raw, boot = _prefix_world(
        callee_code=caller, authenticated_memory=True, earlier_leaf=bytes.fromhex(leaf), early_exit=bytes.fromhex(early_exit),
        child_code=helper,
    )
    source = _install(monkeypatch, project, boundary, boot, nested_end=0x1040 + len(caller))
    resolver = _resolver(project)
    link = returns._descend(
        project, returns.RawBootCallRequest8616(source, PREFIX_CALL, ()), raw, boundary, resolver,
    )
    assert link is not None
    record, = returns.independent_boot_child_records_8616(
        project, link.callee_artifact, link.callee_boundary, 0x1056, resolver,
    )
    assert record.failure is owner.EntryDomainCallPreservationFailure8616.SELECTOR_WINDOW_UNPROVED
    prefix = returns.prove_nested_boot_prefix_8616(project, link, 0x1056, resolver)
    assert (prefix is not None and prefix.complete) is proved
    if proved:
        assert dict(prefix.callsite_call_state).get("bp") == (None if leaf == "31edc3" else 252)
        changed = 0x1080 if helper else 0x1059 + offset
        project.loader.memory.store(0x1098 if helper == _VALID_SWITCH else changed, b"\xf4")
        assert not prefix.complete


_SLOT_WRITE = (_VALID_SWITCH[:24] + bytes.fromhex("9c009500 5853c3")).ljust(48, b"\x90") + _STACK_PROBE
_GUARD_WRITE = (_VALID_SWITCH[:24] + bytes.fromhex("9c009500 c706b600ffffc3")).ljust(48, b"\x90") + _STACK_PROBE


@pytest.mark.parametrize("switch", [_VALID_SWITCH, _CHANGED_SWITCH, _LATE_WRITE, _SLOT_WRITE, _GUARD_WRITE],
                         ids=["valid", "early", "late", "saved-word", "probe-limit"])
def test_repeated_guarded_calls_share_only_frame_independent_effects(monkeypatch, switch):
    """Cross the same probe and dispatch at distinct live IPs, withdrawing on table changes."""
    from inertia.ir import real16_boot_return as returns
    from inertia.ir.real16_invocation_domain import observe_invocation_censuses_8616

    calls = b"".join(b"\xe8" + (0x1014 - site - 3).to_bytes(2, "little", signed=True)
                     for site in range(0x1056, 0x1077, 3))
    caller = bytes.fromhex("55 8bec 83ec04 c746fc0000 eb03 ff46fc 837efc0c 7d")
    caller += bytes([len(calls) + 2]) + calls + bytes([0xeb, 0xf5 - len(calls)]) + bytes.fromhex("8be5 5d c3")
    leaf = bytes.fromhex("558bec31c0e894005deb61" if switch in (_LATE_WRITE, _SLOT_WRITE, _GUARD_WRITE) else "558bec31c0e884005deb61")
    project, boundary, raw, boot = _prefix_world(
        callee_code=caller, authenticated_memory=True, earlier_leaf=leaf, child_code=switch,
    )
    source = _install(monkeypatch, project, boundary, boot, nested_end=0x1040 + len(caller))
    resolver = _resolver(project)
    link = returns._descend(project, returns.RawBootCallRequest8616(source, PREFIX_CALL, ()), raw, boundary, resolver)
    assert link is not None
    with observe_invocation_censuses_8616() as rows:
        prefix = returns.prove_nested_boot_prefix_8616(project, link, 0x1056, resolver)
    if switch != _VALID_SWITCH:
        assert prefix is None
        return
    assert prefix is not None and prefix.complete, rows[-1].failure
    assert dict(prefix.callsite_call_state)["bp"] == 252
    project.loader.memory.store(0x1098, b"\x00")
    assert not prefix.complete


def test_managed_child_consumes_one_fresh_boot_parent(monkeypatch):
    """Managed descent must spend one root census while preserving source withdrawal."""
    from inertia.ir.real16_invocation_domain import observe_invocation_censuses_8616
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    project, boundary, _, boot = _prefix_world()
    source = _install(monkeypatch, project, boundary, boot)
    with declared_entry_dependency_traversal_scope_8616(), observe_invocation_censuses_8616() as rows:
        child = owner._registered_invocation_premise_8616(
            project, 0x1080, 0x1080, source, owner._PremiseResolution8616(),
        )
        assert child is not None and child.complete
        assert sum(row.function_addr == HEAD and row.callsite_addr == CALLSITE and row.failure is None for row in rows) == 1
        assert sum(row.function_addr == 0x1080 and row.callsite_addr == 0x1080 and row.failure is None for row in rows) == 1
        project.loader.memory.store(PREFIX_CALLEE, b"\xf4")
        assert not child.complete


def test_managed_parent_requires_same_live_traversal(monkeypatch):
    """Sibling demands share only a still-admitted raw parent in this traversal."""
    from inertia.ir.real16_invocation_domain import observe_invocation_censuses_8616
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    project, boundary, _, boot = _prefix_world()
    source = _install(monkeypatch, project, boundary, boot)
    resolution = owner._PremiseResolution8616()

    def request():
        return owner._registered_invocation_premise_8616(project, HEAD, CALLSITE, source, resolution)

    # Publish the prefix callees before measuring two identical native imports.
    with declared_entry_dependency_traversal_scope_8616():
        warm = request()
        assert warm is not None and warm.complete

    with declared_entry_dependency_traversal_scope_8616(), observe_invocation_censuses_8616() as rows:
        first = request()
        assert first is not None and first.complete
        again = request()
        assert again is not None and again.complete
        assert sum(row.function_addr == HEAD and row.callsite_addr == CALLSITE and row.failure is None for row in rows) == 1
    with declared_entry_dependency_traversal_scope_8616(), observe_invocation_censuses_8616() as rows:
        fresh = request()
        assert fresh is not None and fresh.complete
        assert any(row.function_addr == HEAD and row.callsite_addr == CALLSITE for row in rows)
        project.loader.memory.store(PREFIX_CALLEE, b"\xf4")
        assert request() is None


def test_managed_nested_site_needs_no_publication(monkeypatch):
    """A prefix to the first CALL cannot grant registration to a two-call body."""
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    project, boundary, _, boot = _prefix_world(child_code=bytes.fromhex("e8bdff e8baff c3"))
    source = _install(monkeypatch, project, boundary, boot)
    with declared_entry_dependency_traversal_scope_8616():
        child = owner._registered_invocation_premise_8616(
            project, 0x1080, 0x1080, source, owner._PremiseResolution8616(),
        )
        assert child is not None and child.complete
        registered = owner.registered_function_ir_artifact_8616(project, 0x1080)
        assert registered.failure is owner.FunctionIRArtifactFailure8616.NOT_REGISTERED
        project.loader.memory.store(PREFIX_CALLEE, b"\xf4")
        assert not child.complete


def test_managed_nested_site_keeps_unproved_predecessor(monkeypatch):
    """A demand for the middle CALL still crosses the unmapped first callee."""
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    project, boundary, _, boot = _prefix_world(child_code=bytes.fromhex("e87d00 e8baff e8b7ff c3"))
    source = _install(monkeypatch, project, boundary, boot)
    with declared_entry_dependency_traversal_scope_8616():
        child = owner._registered_invocation_premise_8616(
            project, 0x1080, 0x1083, source, owner._PremiseResolution8616(),
        )
        assert child is None


@pytest.mark.parametrize(("switch", "mutation"), [(_VALID_SWITCH, 0x1098), (_VALID_SWITCH, 0x1087), (_CHANGED_SWITCH, None)],
                         ids=["table-byte", "guard-byte", "table-write"])
def test_managed_switch_crosses_prior_call_once(monkeypatch, switch, mutation):
    """A sibling demand validates the first switch on live memory without re-entering its caller."""
    from inertia.ir.real16_invocation_domain import observe_invocation_censuses_8616
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    caller = bytes.fromhex("558bec83ec04 e8cbff e8c8ff 8be55dc3")
    project, boundary, _, boot = _prefix_world(
        callee_code=caller, earlier_leaf=bytes.fromhex("558bec31c0e884005deb61"),
        authenticated_memory=True, child_code=switch,
    )
    source = _install(monkeypatch, project, boundary, boot, nested_end=PREFIX_CALLEE + len(caller))
    with (declared_entry_dependency_traversal_scope_8616(), owner._collection_premise_resolution_8616(project),
          observe_invocation_censuses_8616() as rows):
        resolution = owner._active_premise_resolution_8616(project)
        assert resolution is not None
        prefix = owner._registered_invocation_premise_8616(project, PREFIX_CALLEE, 0x1049, source, resolution)
        if switch != _VALID_SWITCH:
            assert prefix is None
            return
        assert prefix is not None and prefix.complete
        assert not any(row.function_addr == PREFIX_CALLEE and row.callsite_addr == 0x1046 for row in rows)
        project.loader.memory.store(mutation, b"\xf4")
        assert not prefix.complete


def _guarded_return_world(monkeypatch, *, with_arguments=False):
    """Build a loop with three separately authenticated guarded callsites."""
    caller = bytes.fromhex("558bec83ec04 c746fc0000 eb03 ff46fc 837efc0c 7d0b e8bbff e8b8ff e8b5ff ebec 8be55dc3")
    if with_arguments:
        caller = bytes.fromhex(
            "558bec83ec04 c746fc0000 eb03 ff46fc 837efc0c 7d17 "
            "50 e8baff 83c402 50 e8b3ff 83c402 50 e8acff 83c402 ebe0 8be55dc3"
        )
    project, boundary, raw, boot = _prefix_world(
        callee_code=caller, earlier_leaf=bytes.fromhex("558bec31c0e884005deb61"),
        authenticated_memory=True, child_code=_VALID_SWITCH,
    )
    source = _install(monkeypatch, project, boundary, boot, nested_end=PREFIX_CALLEE + len(caller))
    return project, boundary, raw, source


def test_guarded_return_group_uses_one_live_census(monkeypatch):
    """One whole caller return must authenticate each sibling and revoke the group together."""
    from dataclasses import replace

    from inertia.ir import real16_boot_return as returns
    from inertia.ir import vex_import
    from inertia.ir.real16_invocation_domain import observe_invocation_censuses_8616
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    project, boundary, raw, source = _guarded_return_world(monkeypatch)
    resolver = _resolver(project)
    with declared_entry_dependency_traversal_scope_8616(), observe_invocation_censuses_8616() as rows:
        link = returns._descend(project, returns.RawBootCallRequest8616(source, PREFIX_CALL, ()), raw, boundary, resolver)
        assert link is not None
        bundle = vex_import._import_raw_x86_16_function_bundle_8616(project, link.callee_boundary)
        link = replace(link, callee_artifact=bundle.artifact)
        scope = returns.prove_nested_boot_return_8616(project, link, resolver)
        assert scope is not None and scope.complete
        sites = (0x1056, 0x1059, 0x105C)
        group = scope.guarded_call_returns_8616(0x1014, sites)
        assert tuple(row.callsite_addr for row in group) == sites
        assert all(row.selector == 0x100 and row.table_addr == 0x1098 and row.word_count == 2 for row in group)
        assert tuple(row.return_ip for row in group) == (0x59, 0x5C, 0x5F)
        siblings = [row for row in rows if row.function_addr == PREFIX_CALLEE and row.failure is None]
        assert len(siblings) == 1
        assert set(siblings[0].guarded_returns) == set(group)
        assert not scope.guarded_call_returns_8616(0x1014, (*sites, sites[0]))
        assert not scope.guarded_call_returns_8616(0x1015, sites)
        assert not scope.guarded_call_returns_8616(0x1014, (*sites, 0x104F))
        view = vex_import.prove_scoped_x86_16_ir_function_view_8616(
            project, bundle, link.callee_boundary, invocation_scope=scope,
        )
        assert view.failure is None, view.failure
        assert view.proof.invocation_scope is scope
        assert view.complete_for(scope)
        from inertia.ir.guarded_call_projection import guarded_call_records_8616

        records = guarded_call_records_8616(scope, bundle.artifact, link.callee_boundary)
        assert {record.callsite_addr for record in records} == set(sites)
        record = records[0]
        assert record.preserved_registers_for(scope) == ("cs",)
        assert not record.complete and not record.complete_for(link.parent)
        assert not replace(record, target_addr=0x1015).complete_for(scope)
        assert not replace(record, instruction=records[1].instruction).complete_for(scope)
        assert not replace(record, guarded_return=group[1]).complete_for(scope)
        assert not replace(record, materialized_count=0).complete_for(scope)
        assert not replace(record, failure_count=1).complete_for(scope)
        assert not guarded_call_records_8616(scope, replace(bundle.artifact), link.callee_boundary)
        assert not replace(scope, guarded_returns=group[:-1]).complete
        project.loader.memory.store(0x1098, b"\xf4")
        assert not scope.guarded_call_returns_8616(0x1014, sites)
        assert not record.complete_for(scope)


def test_worker_guarded_view_owns_the_pending_bundle(monkeypatch):
    """A worker-supplied body must be authenticated before the guarded CALLs apply."""
    from dataclasses import replace

    from inertia.ir import vex_import
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    project, _, _, source = _guarded_return_world(monkeypatch)
    boundary = owner._exact_boundary_for_8616(project, PREFIX_CALLEE)
    assert boundary is not None
    bundle = vex_import.raw_x86_16_function_bundle_8616(project, boundary)
    from inertia.ir.guarded_boot_view import GuardedBootStatus, prepare_guarded_boot_view_8616

    with declared_entry_dependency_traversal_scope_8616():
        result = prepare_guarded_boot_view_8616(project, source, boundary, bundle)
        assert result.status is GuardedBootStatus.APPLIED
        assert result.scope.chain.callee_artifact is bundle.artifact
        assert result.scope.chain.callee_boundary is boundary
        assert result.view.complete_for(result.scope)
        from inertia.ir.entry_jump_domain import ScopedCallTargetStatus8616
        from inertia.ir.entry_projection_mode import EntryProjectionMode8616, entry_projection_mode_for_scope_8616

        cfg = result.view.cfg_projection_for(result.scope, mode=EntryProjectionMode8616.CALL_TARGETS)
        assert cfg is not None
        assert cfg.call_target_status is ScopedCallTargetStatus8616.ADMITTED, cfg.call_target_stats
        assert len(cfg.call_targets) == 3
        assert {(row.instruction.addr, row.target, row.next_addr) for row in cfg.call_targets} == {
            (site, 0x1014, site + 3) for site in (0x1056, 0x1059, 0x105C)
        }
        assert all(row.scope is result.scope for row in cfg.call_targets)
        assert not any(block.refusals for block in cfg.blocks)
        assert entry_projection_mode_for_scope_8616(result.scope) is EntryProjectionMode8616.CALL_TARGETS
        assert entry_projection_mode_for_scope_8616(result.scope.chain.parent) is EntryProjectionMode8616.CONTROL_ONLY
        assert result.to_dict()["call_target_status"] is ScopedCallTargetStatus8616.ADMITTED
        assert result.to_dict()["call_target_stats"] == cfg.call_target_stats.to_dict()
        assert result.to_dict()["pending_blocks"] == ()
        from inertia.ir.guarded_boot_view import _classify_projection

        pending = {b.addr: b.refusals for b in bundle.artifact.blocks if b.refusals}
        assert pending
        partial = _classify_projection(result.scope, result.view, replace(cfg, pending=pending))
        assert partial.status is GuardedBootStatus.PENDING_CONTROL
        assert partial.pending_blocks == tuple(pending)
        for invalid in (replace(cfg, call_targets=cfg.call_targets[:-1]),
                        replace(cfg, call_target_status=ScopedCallTargetStatus8616.NOT_REQUESTED),
                        replace(cfg, call_target_stats=replace(cfg.call_target_stats, failure_count=1))):
            assert _classify_projection(result.scope, result.view, invalid).status is GuardedBootStatus.TARGETS_UNPROVED
        stale = replace(bundle, artifact=replace(bundle.artifact, blocks=bundle.artifact.blocks[:-1]))
        denied = prepare_guarded_boot_view_8616(project, source, boundary, stale)
        assert denied.status is GuardedBootStatus.STALE_BODY
        assert denied.scope is None and denied.view is None
        project.loader.memory.store(0x1098, b"\xf4")
        assert result.view.cfg_projection_for(result.scope, mode=EntryProjectionMode8616.CALL_TARGETS) is None


def test_worker_guarded_view_keeps_deadline_stage_and_budget(monkeypatch):
    """An expired caller budget must stop before reconstruction and retain its actual owner."""
    from dataclasses import replace

    from inertia.ir import vex_import
    from inertia.ir.guarded_boot_view import GuardedBootStatus, prepare_guarded_boot_view_8616
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    project, _, _, source = _guarded_return_world(monkeypatch)
    boundary = owner._exact_boundary_for_8616(project, PREFIX_CALLEE)
    bundle = vex_import.raw_x86_16_function_bundle_8616(project, boundary)
    changed = prepare_guarded_boot_view_8616(project, replace(source), boundary, bundle)
    assert changed.status is GuardedBootStatus.SOURCE_CHANGED
    with declared_entry_dependency_traversal_scope_8616() as traversal:
        monkeypatch.setattr("inertia.ir.direct_evidence_deadline.deadline_reached_8616", lambda deadline: True)
        result = prepare_guarded_boot_view_8616(project, source, boundary, bundle)
        assert result.status is GuardedBootStatus.DEADLINE
        report = result.to_dict()
        assert report["stage"] == "raw_body"
        assert report["shared_units"] == traversal.census_work_units
        assert report["shared_limit"] == traversal.census_work_limit
        assert result.scope is None and result.view is None


def test_pending_worker_consumes_guarded_calls_only_on_live_entry(monkeypatch):
    """Recover pending control from launch evidence without manufacturing a declaration."""
    from types import SimpleNamespace

    from inertia.ir import declared_entry_pipeline as pipeline
    from inertia.pipeline.errors import PipelineHardError
    from inertia.semantics.scoped_call_projection import scoped_call_semantic_input_8616

    project, _, _, source = _guarded_return_world(monkeypatch)
    codegen = SimpleNamespace()
    entry = pipeline.prepare_declared_entry_pipeline_8616(project, codegen, PREFIX_CALLEE)
    assert type(entry) is pipeline.GuardedBootEntry8616
    assert entry.source is source
    assert entry.scope.chain.callee_artifact is entry.bundle.artifact
    pipeline.retain_declared_entry_pipeline_8616(codegen, entry)
    assert pipeline.prepare_declared_entry_pipeline_8616(project, codegen, PREFIX_CALLEE) is entry
    function = SimpleNamespace(addr=PREFIX_CALLEE)
    semantic = scoped_call_semantic_input_8616(project, codegen, function, entry.bundle.artifact)
    assert semantic is not None
    assert semantic.authenticate()
    cfg = semantic.view.cfg_projection_for(semantic.scope, mode=semantic.projection_mode)
    assert len(cfg.call_targets) == 3
    project.loader.memory.store(0x1098, b"\xf4")
    with pytest.raises(PipelineHardError, match="incomplete native coverage") as failure:
        scoped_call_semantic_input_8616(project, codegen, function, entry.bundle.artifact)
    from inertia.ir.ir_boundary_cfg import IRBoundaryCoverageFailure8616

    assert failure.value.details["coverage_failure"] is IRBoundaryCoverageFailure8616.SCOPED_VIEW_REFUSED
    assert failure.value.details["failure_count"] == 1
    with pytest.raises(PipelineHardError, match="guarded"):
        pipeline.prepare_declared_entry_pipeline_8616(project, codegen, PREFIX_CALLEE)


def test_guarded_boot_worker_ledger_is_lazy_shared_and_released(monkeypatch):
    """Keep one proof through semantic consumption, even on exceptional worker exit."""
    from types import SimpleNamespace

    from inertia.ir import declared_entry_pipeline as pipeline
    from inertia.ir.guarded_boot_view import guarded_boot_worker_8616
    from inertia.ir.native_import_surface_cache import native_import_request_8616
    from inertia.ir.segment_call_preservation import _AMBIENT_DEPENDENCY_TRAVERSAL_8616 as active
    from inertia.semantics.scoped_call_projection import scoped_call_semantic_input_8616

    project, _, _, _ = _guarded_return_world(monkeypatch)
    codegen = SimpleNamespace()
    assert active.get() is None
    with pytest.raises(RuntimeError, match="worker exit"), native_import_request_8616(), guarded_boot_worker_8616(project):
        assert active.get() is None
        entry = pipeline.prepare_declared_entry_pipeline_8616(project, codegen, PREFIX_CALLEE)
        ledger = active.get()
        assert ledger is not None and ledger.census_work_units > 0
        limit = ledger.effective_census_deadline_8616
        pipeline.retain_declared_entry_pipeline_8616(codegen, entry)
        result = scoped_call_semantic_input_8616(project, codegen, SimpleNamespace(addr=PREFIX_CALLEE), entry.bundle.artifact)
        assert result is not None and result.authenticate()
        assert active.get() is ledger and ledger.effective_census_deadline_8616 == limit
        project.loader.memory.store(0x1098, b"\xf4")
        assert not result.authenticate()
        raise RuntimeError("worker exit")
    assert active.get() is None


@pytest.mark.parametrize("with_arguments", [True, False])
def test_guarded_stack_positions_follow_live_return_evidence(monkeypatch, with_arguments):
    """Use the semantic caller projection only while its guarded near returns are current."""
    from dataclasses import replace
    from types import SimpleNamespace

    from inertia.alias.scoped_call_stack_positions import prove_scoped_call_stack_position_8616
    from inertia.ir.guarded_boot_view import guarded_boot_worker_8616
    from inertia.ir.native_import_surface_cache import native_import_request_8616
    from inertia.lowering.scoped_call_overlay import effective_scoped_call_inputs_8616
    from tests.ir.test_declared_entry_pipeline_attach import _run_full_prefix

    project, _, _, _ = _guarded_return_world(monkeypatch, with_arguments=with_arguments)
    project.kb.functions.function(addr=PREFIX_CALLEE, create=True)
    codegen = SimpleNamespace(cfunc=SimpleNamespace(addr=PREFIX_CALLEE), project=project)
    with native_import_request_8616(), guarded_boot_worker_8616(project):
        _run_full_prefix(project, codegen)
        entry = codegen._inertia_declared_entry_pipeline_8616
        assert all(edge.net_sp_delta == 0 for edge in entry.scope.guarded_returns)
        assert project.kb.functions[PREFIX_CALLEE].info["x86_16_declared_entry"]["premise"] == "proven_conditional"
        source = codegen._inertia_vex_ir_artifact
        context, scope = effective_scoped_call_inputs_8616(codegen, source, None, None)
        if not with_arguments:
            assert (context, scope) == (None, None)
            return
        assert scope is entry.scope and context is not None
        assert context.call_deltas_for(scope, source) == {0x1057: 0, 0x105E: 0, 0x1065: 0}
        assert context.call_deltas_for(scope.chain.parent, source) is None

        for block in source.blocks:
            for index, row in enumerate(block.instrs):
                if row.op == "CALL":
                    position = prove_scoped_call_stack_position_8616(
                        source, block.addr, index, scope, None, context=context,
                    )
                    assert position.failure is None, position.failure
                    assert position.complete_for(scope, None)
        edge, *others = scope.guarded_returns
        changed = replace(scope, guarded_returns=(replace(edge, net_sp_delta=None), *others))
        assert not changed.complete
        assert replace(context, guarded_entry=replace(entry, scope=changed)).call_deltas_for(changed, source) is None
        with monkeypatch.context() as swapped:
            swapped.setattr(project, "_inertia_real16_invocation_source_8616", replace(entry.source))
            assert context.call_deltas_for(scope, source) is None
        assert context.call_deltas_for(scope, replace(source)) is None
        project.loader.memory.store(0x1098, b"\xf4")
        assert context.call_deltas_for(scope, source) is None
