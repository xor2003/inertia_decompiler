"""A caller's CALL records to one callee: admitted in proportion to the census they re-derive.

Each CALL record of a caller is proved from the declared entry, so the record of a later call
re-crosses every earlier call on its path. One crossing of a callee that calls a byte-proven
stack probe costs about 1300 census units; the shared ledger of a traversal holds 20000.
"""

from __future__ import annotations

import dataclasses
import hashlib
import io
import time

import angr
import pytest

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.bootstrap import apply_x86_16_bootstrap
from inertia.frontend.x86_16.declared_function_entry import admit_declared_function_entry_8616
from inertia.frontend.x86_16.frontend_direct_callsite_index import build_boundary_direct_callsite_index_8616
from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
from inertia.ir import entry_domain_call_preservation as owner
from inertia.ir.direct_evidence_deadline import direct_evidence_deadline_scope_8616
from inertia.ir.entry_domain_call_preservation import EntryDomainCallPreservation8616
from inertia.ir.native_import_surface_cache import native_import_request_8616
from inertia.ir.real16_invocation_domain import real16_native_census_import_8616
from inertia.ir.segment_call_preservation import (
    SegmentCallDependencyTraversal8616,
    segment_call_dependency_traversal_scope_8616,
)
from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616
from tests.ir.test_declared_function_entry_domain import _recompute, _world
from tools.dosunit.runtime.real16_program_boot import program_from_mz_bytes
from tools.dosunit.runtime.real16_replay_model import LinearRange

pytestmark = pytest.mark.decompiler

CALLEE = 0x1010
CALLER = 0x1040
BODY = 0x1020
LIMIT = 0x1038
#: ``pop cx; mov bx,sp; sub bx,ax; jb failure; cmp bx,[LIMIT]; jb +4; mov sp,bx; jmp cx``
#: and the failure path ``mov ah,4ch; int 21h; jmp $``: the Microsoft stack probe of MS C 5.1.
PROBE = bytes.fromhex("598bdc2bd8720a3b1e") + LIMIT.to_bytes(2, "little") + bytes.fromhex("72048be3ffe1b44ccd21ebfe")
#: ``push bp; mov bp,sp; mov ax,4; call probe; pop bp; ret``: the frame of every MS C 5.1 function.
PROBE_CALLEE = bytes.fromhex("558becb80400e8") + (BODY - CALLEE - 9).to_bytes(2, "little") + bytes.fromhex("5dc3")
LEAF_CALLEE = bytes.fromhex("40c3")
_SHARED_CENSUS_LIMIT = 20000


def _caller(calls: int) -> bytes:
    """Return ``mov ax,0x1234``, ``calls`` near calls of the callee and ``ret``."""
    caller = bytes.fromhex("b83412")
    address = CALLER + len(caller)
    for _ in range(calls):
        relative = (CALLEE - address - 3) & 0xFFFF
        caller += bytes([0xE8, relative & 0xFF, relative >> 8])
        address += 3
    return caller + b"\xc3"


def _file(linear: int) -> int:
    """Return the file offset of a linear address: the module lies behind two header paragraphs."""
    return linear - 0x1000 + 0x20


def _world_of(calls: int, callee: bytes, body: bytes) -> tuple:
    """Build authentic caller inputs for a callee that the caller calls ``calls`` times."""
    apply_x86_16_bootstrap()
    _project, original, old_link = _world()
    caller = _caller(calls)
    source = bytearray(original.source)
    source[_file(CALLER):_file(CALLER) + len(caller)] = caller
    source[_file(CALLEE):_file(CALLEE) + len(callee)] = callee
    ranges = [LinearRange(0x1000, 2), LinearRange(CALLEE, len(callee)), LinearRange(CALLER, len(caller))]
    if body:
        source[_file(BODY):_file(BODY) + len(body)] = body
        ranges.append(LinearRange(BODY, len(body)))
    boot = program_from_mz_bytes(bytes(source), original.environment, code_ranges=tuple(ranges))
    module = boot.image.chunks[0][1]
    project = angr.Project(io.BytesIO(module), main_opts={
        "backend": "blob", "arch": Arch86_16(), "base_addr": 0x1000, "entry_point": 0x1000,
    }, auto_load_libs=False)
    boundary = exact_function_range_boundary_8616(project, CALLER, CALLER + len(caller))
    assert boundary is not None
    artifact = real16_native_census_import_8616(project, boundary)
    assert artifact is not None
    spec = dataclasses.replace(
        old_link.admission.spec,
        source_sha256=hashlib.sha256(boot.source).hexdigest(),
        relocated_sha256=hashlib.sha256(module).hexdigest(),
        native_sha256=hashlib.sha256(caller).hexdigest(),
        entry_offset=0x40, range_start=CALLER, range_end=CALLER + len(caller),
    )
    admission = admit_declared_function_entry_8616(
        spec, source=boot.source, loaded_module=module, environment_sha256=spec.environment_sha256,
    )

    def resolver(instruction: object) -> object:
        return resolve_direct_call_target_from_instruction_8616(project, instruction)

    index = build_boundary_direct_callsite_index_8616(boundary, direct_target_resolver=resolver)
    owner.install_real16_invocation_source_8616(project, owner.Real16InvocationSource8616(
        boot, _recompute, index, function_entries=(admission,),
    ))
    return project, boot, artifact, boundary, resolver, admission


def _collect(world: tuple) -> tuple[tuple[EntryDomainCallPreservation8616, ...], int]:
    """Return the caller's CALL records and the shared census units of one collection."""
    project, _boot, artifact, boundary, resolver, _admission = world
    with (
        direct_evidence_deadline_scope_8616(project, time.monotonic() + 120),
        native_import_request_8616(),
        segment_call_dependency_traversal_scope_8616() as traversal,
    ):
        records = owner.collect_entry_domain_call_preservations_8616(
            project, artifact, boundary, direct_target_resolver=resolver,
        )
        assert isinstance(traversal, SegmentCallDependencyTraversal8616)
        return records, traversal.census_work_units


@pytest.fixture
def two_calls_to_a_probe_callee() -> tuple:
    """Return a caller with two calls to a callee that calls the stack probe."""
    return _world_of(2, PROBE_CALLEE, PROBE)


@pytest.fixture
def many_calls_to_a_probe_callee() -> tuple:
    """Return a caller with twenty calls to a callee that calls the stack probe."""
    return _world_of(20, PROBE_CALLEE, PROBE)


@pytest.fixture
def many_calls_to_a_leaf_callee() -> tuple:
    """Return a caller with twenty calls to a callee without a nested call."""
    return _world_of(20, LEAF_CALLEE, b"")


def test_two_calls_to_a_probe_callee_admit_both_records(two_calls_to_a_probe_callee: tuple) -> None:
    """The first record crosses nothing and the second one call: both close."""
    records, units = _collect(two_calls_to_a_probe_callee)
    assert [record.callsite_addr for record in records] == [0x1043, 0x1046]
    assert all(record.failure is None and record.callee is not None and record.callee.complete for record in records)
    assert units < _SHARED_CENSUS_LIMIT


@pytest.mark.xfail(
    strict=True,
    reason="census budget: the record of a later call re-crosses every earlier call from the entry",
)
def test_every_record_of_twenty_calls_to_a_probe_callee_is_admitted(many_calls_to_a_probe_callee: tuple) -> None:
    """The record of the twentieth call crosses nineteen earlier ones inside the shared ledger."""
    records, _units = _collect(many_calls_to_a_probe_callee)
    assert len(records) == 20
    assert [record.callsite_addr for record in records if record.failure is not None] == []


@pytest.mark.xfail(
    strict=True,
    reason="census budget: the record of a later call re-crosses every earlier call from the entry",
)
def test_every_record_of_twenty_calls_to_a_leaf_callee_is_admitted(many_calls_to_a_leaf_callee: tuple) -> None:
    """Even a leaf callee costs a share of the ledger per earlier call."""
    records, _units = _collect(many_calls_to_a_leaf_callee)
    assert len(records) == 20
    assert [record.callsite_addr for record in records if record.failure is not None] == []
