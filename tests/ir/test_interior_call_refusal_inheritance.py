"""Layer: IR tests.
Responsibility: a stop that follows a row already observed refusing — the row itself, or an
interior CALL whose closure callee refused — inherits that refusal instead of re-deriving it;
resource refusals, looped stops and every other input still derive.
"""
import hashlib
import io
import time
from dataclasses import replace
from types import SimpleNamespace

import angr
import pytest

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.bootstrap import apply_x86_16_bootstrap
from inertia.frontend.x86_16.declared_function_entry import (
    DeclaredEntryMemory8616,
    DeclaredEntryReturn8616,
    DeclaredEntryReturnKind8616,
    DeclaredFunctionEntryAdmission8616,
    DeclaredFunctionEntrySpec8616,
    admit_declared_function_entry_8616,
)
from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
from inertia.ir import entry_domain_call_preservation as intake
from inertia.ir import real16_invocation_domain as domain
from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr
from inertia.ir.real16_declared_interrupt8616 import declared_environment_digest_8616
from inertia.ir.real16_path_memory8616 import path_memory_initial_8616
from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616
from inertia.ir.segment_effect_closure import SegmentEffectClosureResult8616
from tests.ir import test_x86_16_declared_interrupt_boundary as native
from tests.ir.test_declared_function_entry_domain import _recompute
from tools.dosunit.runtime.real16_program_boot import program_from_mz_bytes
from tools.dosunit.runtime.real16_replay_model import LinearRange

pytestmark = pytest.mark.decompiler

# mov ax,0x1234 ; call 0x102b ; call 0x1034 ; ret
PARENT = bytes.fromhex("b83412e80500e80b00c3")
# 0x102b: mov ax,[0x60] ; mov sp,ax ; call 0x1033 ; ret  — the nested CALL is in the head block
CHILD = bytes.fromhex("a1600089c4e80000c3")
FIRST_CALL = 0x1023
SECOND_CALL = 0x1026
NESTED_CALL = 0x1030
_FOREIGN_CHAIN = object()
_REFUSAL = domain.Real16InvocationFailure8616.CALLEE_WRITE_UNPROVEN
_RESOURCE = domain.Real16InvocationFailure8616.CENSUS_WORK_EXCEEDED


def _rows(artifact: IRFunctionArtifact, op: str = "CALL") -> list[IRInstr]:
    """Return the artifact's rows of one op in block order."""
    return [row for block in artifact.blocks for row in block.instrs if row.op == op]


def _world() -> tuple[object, object, domain.DeclaredFunctionEntryLink8616, IRFunctionArtifact]:
    """Build a declared root with two interior CALLs; the first callee nests a CALL in its head block."""
    apply_x86_16_bootstrap()
    image = bytearray(0x80)
    image[:2] = bytes.fromhex("0f0b")  # Header startup is deliberately unsupported.
    image[0x20:0x20 + len(PARENT)] = PARENT
    image[0x2b:0x2b + len(CHILD)] = CHILD
    image[0x34] = 0xC3
    image[0x60:0x62] = bytes.fromhex("3412")
    image[0x70] = 0xC3
    header = bytearray(32)
    header[:2] = b"MZ"
    for offset, value in ((2, 160), (4, 1), (8, 2), (10, 0x10), (12, 0x40),
                          (14, 0x10), (16, 0x100), (24, 0x1c)):
        header[offset:offset + 2] = value.to_bytes(2, "little")
    source = bytes(header + image)
    environment = replace(native._environment(), psp_segment=0xF0, allocation=bytes(0x500))
    boot = program_from_mz_bytes(source, environment, code_ranges=(
        LinearRange(0x1000, 2), LinearRange(0x1020, len(PARENT)), LinearRange(0x1070, 1),
        LinearRange(0x102B, len(CHILD)), LinearRange(0x1034, 1),
    ))
    module = boot.image.chunks[0][1]
    project = angr.Project(io.BytesIO(module), main_opts={
        "backend": "blob", "arch": Arch86_16(), "base_addr": 0x1000, "entry_point": 0x1000,
    }, auto_load_libs=False)
    boundary = exact_function_range_boundary_8616(project, 0x1020, 0x1020 + len(PARENT))
    assert boundary is not None
    artifact = domain.real16_native_census_import_8616(project, boundary)
    assert artifact is not None
    child_boundary = exact_function_range_boundary_8616(project, 0x102B, 0x102B + len(CHILD))
    assert child_boundary is not None
    child = domain.real16_native_census_import_8616(project, child_boundary)
    assert child is not None
    digest = declared_environment_digest_8616(environment)
    assert digest is not None
    spec = DeclaredFunctionEntrySpec8616(
        version=1, source_sha256=hashlib.sha256(source).hexdigest(),
        relocated_sha256=hashlib.sha256(module).hexdigest(), load_segment=0x100,
        entry_segment=0x100, entry_offset=0x20, range_start=0x1020, range_end=0x1020 + len(PARENT),
        native_sha256=hashlib.sha256(PARENT).hexdigest(), environment_sha256=digest,
        use_environment_memory=False, registers=(("ds", 0x100), ("sp", 0x80), ("ss", 0x120)),
        memory=(DeclaredEntryMemory8616(0x1280, bytes.fromhex("7000")),),
        return_boundary=DeclaredEntryReturn8616(DeclaredEntryReturnKind8616.NEAR, 0x100, 0x70),
    )
    admission = admit_declared_function_entry_8616(
        spec, source=source, loaded_module=module, environment_sha256=digest,
    )
    assert isinstance(admission, DeclaredFunctionEntryAdmission8616)
    return project, boot, domain.DeclaredFunctionEntryLink8616(admission, artifact, boundary), child


def _record(
    link: domain.DeclaredFunctionEntryLink8616, callee: object = None,
) -> intake.EntryDomainCallPreservation8616:
    """Build one in-flight record bound to the root's first interior CALL row."""
    block = link.artifact.blocks[0]
    return intake._refused_result_8616(
        link.artifact, link.boundary, block, block.instrs[-1], None, None, callee, FIRST_CALL, None,
        intake.EntryDomainCallPreservationFailure8616.CALLER_BINDING_MISMATCH,
    )


def _refusal(
    project: object, boot: object, link: domain.DeclaredFunctionEntryLink8616,
    child: IRFunctionArtifact, proof: object, **changes: object,
) -> domain._RootRowRefusal8616:
    """Return the refusal a census of the root observed at its first interior CALL, as it retains it."""
    first, _second = _rows(link.artifact)
    return replace(
        domain._RootRowRefusal8616(
            domain._declared_root_identity_8616(project, link, boot, _recompute, None, ()),
            link.artifact.blocks[0], first, proof, child, _REFUSAL,
        ), **changes,
    )


def _ctx(**overrides: object) -> domain._PathCensusContext8616:
    """Build a census context with inert fields; only the tested fields carry meaning."""
    fields: dict[str, object] = {
        "project": None, "selector": 0, "image": None, "boot": None, "chain": _FOREIGN_CHAIN,
        "call_preservations": (),
        "entry_call_preservations": (), "declared_services": (), "environment_digest": None,
        "environment": None, "arena": None, "service_consumptions": [], "stop_block_addr": 0x1020,
        "callsite_addr": SECOND_CALL, "callsite_call_state": None, "callsite_memory": None,
        "manifest": set(), "machine_bytes": {},
        "native_blocks": {}, "checked_stores": 0, "censused_callees": set(), "raw_facts": set(),
        "normalized_facts": set(), "classified_facts": set(), "materialized_facts": set(), "failures": 0,
        "work_units": 0, "work_limit": 1000000, "deadline": time.monotonic() + 30.0,
        "first_failure_site": None,
    }
    fields.update(overrides)
    return domain._PathCensusContext8616(**fields)


def _closure(child: IRFunctionArtifact) -> SegmentEffectClosureResult8616:
    """Build a universal closure proof over ``child`` whose completeness the crossing never replays."""
    return SegmentEffectClosureResult8616(
        SimpleNamespace(artifact=child, scoped_view=None), SimpleNamespace(invocation_scope=None),
        None, (), (), 0, 0, 0, 0, 0,
    )


def test_world_has_the_structural_shape() -> None:
    """The fixture is a root whose two CALLs each end a block, and a callee whose head block nests a CALL."""
    _project, _boot, link, child = _world()
    assert [block.addr for block in link.artifact.blocks] == [0x1020, SECOND_CALL, 0x1029]
    assert [row.addr for row in _rows(link.artifact)] == [FIRST_CALL, SECOND_CALL]
    assert link.artifact.blocks[0].instrs[-1].addr == FIRST_CALL
    assert [block.addr for block in child.blocks] == [0x102B, 0x1033]
    assert [row.addr for row in _rows(child)] == [NESTED_CALL]
    assert child.blocks[0].instrs[-1].addr == NESTED_CALL
    assert domain._entry_nested_call_8616(child, child.blocks[0], _rows(child)[0])


@pytest.mark.parametrize(
    ("artifact", "block_index", "row_index", "expected"),
    [
        (IRFunctionArtifact(0x20, (IRBlock(0x20, (IRInstr("MOV", None, (), addr=0x20), IRInstr("CALL", None, (), addr=0x21))),)), 0, 1, True),
        (IRFunctionArtifact(0x20, (IRBlock(0x20, (IRInstr("CJMP", None, (), addr=0x20), IRInstr("CALL", None, (), addr=0x21))),)), 0, 1, False),
        (IRFunctionArtifact(0x20, (IRBlock(0x20, (IRInstr("RET", None, (), addr=0x20), IRInstr("CALL", None, (), addr=0x21))),)), 0, 1, False),
        (IRFunctionArtifact(0x20, (IRBlock(0x20, (IRInstr("MOV", None, (), addr=0x20),), successor_addrs=(0x30,)), IRBlock(0x30, (IRInstr("CALL", None, (), addr=0x30),))), ), 1, 0, False),
        (IRFunctionArtifact(0x20, (IRBlock(0x20, (IRInstr("MOV", None, (), addr=0x20), IRInstr("MOV", None, (), addr=0x21))),)), 0, 1, False),
        (IRFunctionArtifact(0x20, (IRBlock(0x20, (IRInstr("CALL", None, (), addr=0x21),)),)), 0, 0, True),
        (IRFunctionArtifact(0x20, (IRBlock(0x21, (IRInstr("CALL", None, (), addr=0x21),)),)), 0, 0, False),
    ],
)
def test_entry_nested_call_needs_a_head_block_call_before_every_transfer(
    artifact: IRFunctionArtifact, block_index: int, row_index: int, expected: bool,
) -> None:
    """Only a CALL row of the artifact's own head block that no transfer row precedes executes on every entry."""
    block = artifact.blocks[block_index]
    assert domain._entry_nested_call_8616(artifact, block, block.instrs[row_index]) is expected


def test_callee_scope_retains_only_a_structural_callee() -> None:
    """A nested ordinary CALL refuses always; only the head-block one is retained as unsimulable."""
    nested = IRInstr("CALL", None, (), addr=NESTED_CALL)
    structural = IRFunctionArtifact(0x20, (IRBlock(0x20, (IRInstr("MOV", None, (), addr=0x20), nested)),))
    branched = IRFunctionArtifact(0x20, (
        IRBlock(0x20, (IRInstr("CJMP", None, (), addr=0x20),), successor_addrs=(0x30, 0x40)),
        IRBlock(0x30, (IRInstr("CALL", None, (), addr=0x30),)),
        IRBlock(0x40, (IRInstr("RET", None, (), addr=0x40),)),
    ))
    ctx = _ctx(callsite_addr=None)
    with segment_call_dependency_traversal_scope_8616() as traversal:
        row = structural.blocks[0].instrs[1]
        assert domain._cross_call_8616(ctx, structural, structural.blocks[0], row, {}, path_memory_initial_8616()) is _REFUSAL
        assert traversal.unsimulable_callees == {id(structural): (structural, structural.blocks[0], row)}
        late = branched.blocks[1].instrs[0]
        assert domain._cross_call_8616(ctx, branched, branched.blocks[1], late, {}, path_memory_initial_8616()) is _REFUSAL
        assert set(traversal.unsimulable_callees) == {id(structural)}
    assert ctx.crossing_row is None and ctx.first_failure_site is None


def test_unsimulable_closure_refuses_without_simulating() -> None:
    """A bound closure over a retained callee refuses at once and names the nested row."""
    child = _world()[3]
    nested, = _rows(child)
    proof = SimpleNamespace(callee=_closure(child))
    with segment_call_dependency_traversal_scope_8616() as traversal:
        # A callee scope's nested ordinary CALL refuses and retains the callee.
        assert domain._cross_call_8616(
            _ctx(callsite_addr=None), child, child.blocks[0], nested, {}, path_memory_initial_8616(),
        ) is _REFUSAL
        assert traversal.unsimulable_callees == {id(child): (child, child.blocks[0], nested)}
        ctx = _ctx()
        assert domain._unsimulable_closure_refusal_8616(ctx, proof) is _REFUSAL
        assert ctx.first_failure_site == domain.Real16InvocationRefusalSite8616(0x102B, 0x102B, NESTED_CALL)
        # Only the retained callee refuses at once: a helper certificate or a
        # closure over another callee asks for the ordinary simulation.
        other = _world()[3]
        assert domain._unsimulable_closure_refusal_8616(_ctx(), SimpleNamespace(callee=None)) is None
        assert domain._unsimulable_closure_refusal_8616(_ctx(), SimpleNamespace(callee=_closure(other))) is None


def test_unsimulable_closure_refusal_keeps_resource_refusal_first() -> None:
    """An exhausted census reports its resource refusal before the structural one."""
    _project, _boot, _link, child = _world()
    with segment_call_dependency_traversal_scope_8616() as traversal:
        # A callee scope's nested ordinary CALL refuses without any resource check.
        assert domain._cross_call_8616(
            _ctx(callsite_addr=None), child, child.blocks[0], child.blocks[0].instrs[-1], {},
            path_memory_initial_8616(),
        ) is _REFUSAL
        traversal.census_work_units = 1
        traversal.census_work_limit = 0
        spent = _ctx()
        assert domain._unsimulable_closure_refusal_8616(
            spent, SimpleNamespace(callee=_closure(child)),
        ) is _RESOURCE
        assert spent.first_failure_site is None


def test_refused_census_names_the_root_row() -> None:
    """A refusal at a root row names it; a refusal inside a callee names the interior CALL in progress."""
    link, child = _world()[2:]
    first, _second = _rows(link.artifact)
    block = link.artifact.blocks[0]
    record = _record(link, _closure(child))
    nested_site = domain.Real16InvocationRefusalSite8616(0x102B, 0x102B, NESTED_CALL)
    with segment_call_dependency_traversal_scope_8616():
        crossing = _ctx(first_failure_site=nested_site, crossing_row=(block, first, record))
        derived = domain._root_row_refusal_8616(crossing, link.artifact, _REFUSAL)
        assert derived.block is block and derived.instruction is first
        assert derived.proof is record and derived.callee is child and derived.failure is _REFUSAL
        # A row of the root itself: no crossing, no proof, no callee. One
        # machine instruction lifts to several rows; the first names its place.
        root_site = domain.Real16InvocationRefusalSite8616(0x1020, 0x1020, FIRST_CALL)
        own = domain._root_row_refusal_8616(_ctx(first_failure_site=root_site), link.artifact, _REFUSAL)
        machine_row = next(row for row in block.instrs if row.addr == FIRST_CALL)
        assert own.block is block and own.instruction is machine_row
        assert own.proof is None and own.callee is None
        # An address no row of the artifact has names nothing.
        stray = domain.Real16InvocationRefusalSite8616(0x1020, 0x1020, 0x1022)
        assert domain._root_row_refusal_8616(_ctx(first_failure_site=stray), link.artifact, _REFUSAL) is None
        # A resource refusal, a missing crossing, and a foreign row name nothing.
        assert domain._root_row_refusal_8616(crossing, link.artifact, _RESOURCE) is None
        assert domain._root_row_refusal_8616(_ctx(first_failure_site=nested_site), link.artifact, _REFUSAL) is None
        foreign_block = child.blocks[0]
        foreign = _ctx(first_failure_site=nested_site, crossing_row=(foreign_block, foreign_block.instrs[-1], record))
        assert domain._root_row_refusal_8616(foreign, link.artifact, _REFUSAL) is None
        assert domain._root_row_refusal_8616(_ctx(), link.artifact, _REFUSAL) is None


def _looped() -> tuple[IRFunctionArtifact, IRBlock, IRInstr]:
    """Build a head, a body holding the row, a loop latch and an exit arm before the body."""
    call = IRInstr("CALL", None, (), addr=0x30)
    artifact = IRFunctionArtifact(0x20, (
        IRBlock(0x20, (IRInstr("CJMP", None, (), addr=0x20),), successor_addrs=(0x30, 0x60)),
        IRBlock(0x30, (call, IRInstr("JMP", None, (), addr=0x31),), successor_addrs=(0x50,)),
        IRBlock(0x50, (IRInstr("CALL", None, (), addr=0x50),), successor_addrs=(0x30, 0x70)),
        IRBlock(0x60, (IRInstr("RET", None, (), addr=0x60),)),
        IRBlock(0x70, (IRInstr("CALL", None, (), addr=0x70),), successor_addrs=()),
    ))
    return artifact, artifact.blocks[1], call


@pytest.mark.parametrize(
    ("stop_block", "stop_addr", "expected"),
    [
        (1, 0x30, False),   # the row itself is the stop
        (2, 0x50, False),   # the latch's continuation loops back to the row's block
        (4, 0x70, True),    # after the loop: nothing returns to the row's block
        (3, 0x60, False),   # the exit arm bypasses the row
    ],
)
def test_stop_follows_row_only_after_it_and_without_returning(stop_block: int, stop_addr: int, expected: bool) -> None:
    """A stop inherits only when every path to it passes the row and its continuation never comes back."""
    artifact, block, call = _looped()
    assert domain._stop_follows_row_8616(artifact, block, call, artifact.blocks[stop_block], stop_addr) is expected


def test_same_block_stop_follows_only_after_the_row() -> None:
    """Inside one block the census is cut at the stop, so only a later stop walks the row."""
    call = IRInstr("CALL", None, (), addr=0x21)
    block = IRBlock(0x20, (IRInstr("CALL", None, (), addr=0x20), call, IRInstr("RET", None, (), addr=0x22)))
    artifact = IRFunctionArtifact(0x20, (block,))
    assert domain._stop_follows_row_8616(artifact, block, call, block, 0x20) is False
    assert domain._stop_follows_row_8616(artifact, block, call, block, 0x22) is True


def test_dominates_refuses_an_unproven_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing head block, an unreachable stop or a graph beyond the limit never inherits."""
    call = IRInstr("CALL", None, (), addr=0x30)
    body = IRBlock(0x30, (call,), successor_addrs=(0x50,))
    tail = IRBlock(0x50, (IRInstr("RET", None, (), addr=0x50),))
    no_head = IRFunctionArtifact(0x21, (IRBlock(0x20, (IRInstr("JMP", None, (), addr=0x20),), successor_addrs=(0x30,)), body, tail))
    assert domain._block_dominates_8616(no_head, body, tail) is False
    orphan = IRFunctionArtifact(0x20, (IRBlock(0x20, (IRInstr("RET", None, (), addr=0x20),)), body, tail))
    assert domain._block_dominates_8616(orphan, body, tail) is False
    chain = IRFunctionArtifact(0x20, (IRBlock(0x20, (IRInstr("JMP", None, (), addr=0x20),), successor_addrs=(0x30,)), body, tail))
    assert domain._block_dominates_8616(chain, body, tail) is True
    monkeypatch.setattr(domain, "_DOMINANCE_BLOCK_LIMIT_8616", 2)
    assert domain._block_dominates_8616(chain, body, tail) is False
    assert domain._stop_follows_row_8616(chain, body, call, tail, 0x50) is False


def _fresh(project: object, boot: object, link: domain.DeclaredFunctionEntryLink8616, stop: int, **kwargs: object) -> object:
    """Prove one fresh declared-entry domain at ``stop`` under the ambient traversal."""
    return domain.prove_fresh_real16_declared_function_entry_domain_8616(
        project, link, stop, boot=boot, boot_recompute=_recompute, **kwargs,
    )


def _track_constructions(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Record every stop the fresh proof hands to the canonical constructor."""
    constructed: list[int] = []
    original = domain._construct_declared_invocation_domain_8616

    def track(target: object) -> object:
        constructed.append(target.callsite_addr)
        return original(target)

    monkeypatch.setattr(domain, "_construct_declared_invocation_domain_8616", track)
    return constructed


def test_later_stop_inherits_before_admission_and_the_row_itself_derives(monkeypatch: pytest.MonkeyPatch) -> None:
    """A stop after the refused interior CALL inherits; the row's own stop still derives."""
    project, boot, link, child = _world()
    record = _record(link, _closure(child))
    refusal = _refusal(project, boot, link, child, record)
    constructed = _track_constructions(monkeypatch)
    with segment_call_dependency_traversal_scope_8616() as traversal:
        traversal.census_work_limit = 10_000_000
        domain._enroll_root_row_refusal_8616(refusal, SECOND_CALL, refusal.root)
        # A collector hands every stop a fresh pool snapshot; the row's record is the same object.
        assert _fresh(project, boot, link, SECOND_CALL, entry_call_preservations=(record,)) is None
        assert _fresh(project, boot, link, SECOND_CALL, entry_call_preservations=(object(), record)) is None
        assert constructed == []
        assert traversal.census_work_units == 2 * len(link.artifact.blocks)
        domains = traversal.remaining_domains
        assert sum(traversal.root_row_refusal_inheritances.values()) == 2
        baseline = domain.prove_real16_declared_function_entry_domain_8616(
            project, link, FIRST_CALL, boot=boot, boot_recompute=_recompute,
        )
        fresh = _fresh(project, boot, link, FIRST_CALL, entry_call_preservations=(record,))
        assert constructed == [FIRST_CALL]
        # A fresh proof returns a domain only when its derivation succeeded.
        assert (fresh is None) == (baseline.failure is not None)
        assert traversal.remaining_domains < domains


def test_a_root_row_refusal_needs_no_record_to_be_inherited(monkeypatch: pytest.MonkeyPatch) -> None:
    """A refusal at a row that is not a CALL inherits whatever the pool holds."""
    project, boot, link, child = _world()
    block = link.artifact.blocks[0]
    row = block.instrs[0]
    refusal = _refusal(project, boot, link, child, None, block=block, instruction=row,
                       callee=None, failure=domain.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN)
    constructed = _track_constructions(monkeypatch)
    with segment_call_dependency_traversal_scope_8616() as traversal:
        traversal.census_work_limit = 10_000_000
        domain._enroll_root_row_refusal_8616(refusal, SECOND_CALL, refusal.root)
        assert _fresh(project, boot, link, SECOND_CALL) is None
        assert constructed == []
        assert sum(traversal.root_row_refusal_inheritances.values()) == 1


@pytest.mark.parametrize("row_index", [0, -1])
def test_a_call_row_refused_for_want_of_a_record_derives_once_the_pool_binds_it(row_index: int) -> None:
    """A refused CALL row that consumed no record is not the crossing a record-bearing pool binds."""
    project, boot, link, child = _world()
    block = link.artifact.blocks[0]
    row = next(item for item in block.instrs if item.addr == FIRST_CALL) if row_index == 0 else block.instrs[-1]
    record = _record(link, _closure(child))
    refused = _refusal(
        project, boot, link, child, None, block=block, instruction=row, callee=None,
        failure=domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN,
    )
    # The same root inputs with a pool that still binds nothing: the same refusal.
    assert domain._pool_binds_same_crossing_8616((), refused) is True
    assert domain._pool_binds_same_crossing_8616((record,), refused) is False


def test_a_call_row_refused_under_an_offered_record_inherits_only_that_record() -> None:
    """A CALL row the census refused under a bound record keeps that record; only it inherits."""
    project, boot, link, child = _world()
    block = link.artifact.blocks[0]
    record = _record(link, _closure(child))
    root_site = domain.Real16InvocationRefusalSite8616(0x1020, 0x1020, FIRST_CALL)
    refused = domain.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    root = domain._declared_root_identity_8616(project, link, boot, _recompute, None, ())

    def observed(**pool: object) -> domain._RootRowRefusal8616:
        """Return the refusal a root census with this entry pool retains, as enrollment binds its root."""
        return replace(domain._root_row_refusal_8616(
            _ctx(first_failure_site=root_site, **pool), link.artifact, refused,
        ), root=root)

    own = observed(entry_call_preservations=(record,))
    assert own.block is block and own.proof is None and own.callee is None
    assert own.offered is record
    assert domain._pool_binds_same_crossing_8616((record,), own) is True
    # A refreshed record at the same row may now be consumable: it derives.
    assert domain._pool_binds_same_crossing_8616((replace(record),), own) is False
    assert domain._pool_binds_same_crossing_8616((), own) is False
    # No record, or two, leaves the row without a single offered record.
    bare = observed()
    assert bare.offered is None
    assert domain._pool_binds_same_crossing_8616((), bare) is True
    assert domain._pool_binds_same_crossing_8616((record,), bare) is False
    doubled = observed(entry_call_preservations=(record, replace(record)))
    assert doubled.offered is None
    assert domain._pool_binds_same_crossing_8616((record,), doubled) is False


def test_a_resource_refusal_is_never_enrolled(monkeypatch: pytest.MonkeyPatch) -> None:
    """A work-budget refusal depends on the stop's position, so no later stop inherits it."""
    project, boot, link, child = _world()
    record = _record(link, _closure(child))
    refusal = _refusal(project, boot, link, child, record, failure=_RESOURCE)
    constructed = _track_constructions(monkeypatch)
    with segment_call_dependency_traversal_scope_8616() as traversal:
        traversal.census_work_limit = 10_000_000
        domain._enroll_root_row_refusal_8616(refusal, SECOND_CALL, refusal.root)
        assert traversal.root_row_refusals == {}
        assert _fresh(project, boot, link, SECOND_CALL, entry_call_preservations=(record,)) is None
        assert constructed == [SECOND_CALL]


@pytest.mark.parametrize(
    "changed",
    ["record", "no_record", "doubled_record", "recollection", "services", "boot", "project", "coverage"],
)
def test_inherited_lookup_requires_identical_inputs_and_the_bound_record(changed: str) -> None:
    """Only the identical stop-independent inputs and a bound closure over the retained callee inherit."""
    project, boot, link, child = _world()
    other_project, other_boot, _other_link, _other_child = _world()
    record = _record(link, _closure(child))
    refusal = _refusal(project, boot, link, child, record)
    replaced = _record(link)
    inputs: dict[str, object] = {
        "records": (record,), "services": (), "boot": boot, "project": project, "coverage": None,
    }
    if changed == "record":
        inputs["records"] = (replaced,)
    elif changed == "recollection":
        # A later consumer collects the rows again: a new record over the same callee inherits.
        inputs["records"] = (_record(link, _closure(child)),)
    elif changed == "no_record":
        inputs["records"] = ()
    elif changed == "doubled_record":
        inputs["records"] = (record, _record(link, _closure(child)))
    elif changed == "services":
        inputs["services"] = (object(),)  # a distinct tuple: identity, not equality, decides
    elif changed == "boot":
        inputs["boot"] = other_boot
    elif changed == "project":
        inputs["project"] = other_project
    else:
        inputs["coverage"] = object()
    with segment_call_dependency_traversal_scope_8616() as traversal:
        domain._enroll_root_row_refusal_8616(refusal, SECOND_CALL, refusal.root)
        retained, = traversal.root_row_refusals[id(link.artifact)]
        inherited = domain._inherited_root_row_refusal_8616(
            inputs["project"], link, SECOND_CALL, inputs["boot"], _recompute,
            inputs["coverage"], inputs["records"], inputs["services"],  # type: ignore[arg-type]
        )
        assert (inherited is retained) is (changed == "recollection")
        assert domain._inherited_root_row_refusal_8616(
            project, link, SECOND_CALL, boot, _recompute, None, (record,), (),
        ) is retained
        assert domain._inherited_root_row_refusal_8616(
            project, link, FIRST_CALL, boot, _recompute, None, (record,), (),
        ) is None


def test_enrollment_binds_the_row_to_its_root_and_the_callee_to_its_nested_call() -> None:
    """A forged row, a foreign block or a stop that does not follow the row never enrolls."""
    project, boot, link, child = _world()
    record = _record(link, _closure(child))
    refusal = _refusal(project, boot, link, child, record)
    foreign_row = replace(refusal, instruction=IRInstr("CALL", None, (), addr=FIRST_CALL))
    foreign_block = replace(refusal, block=child.blocks[0], instruction=child.blocks[0].instrs[-1])
    with segment_call_dependency_traversal_scope_8616() as traversal:
        domain._enroll_root_row_refusal_8616(foreign_row, SECOND_CALL, refusal.root)
        domain._enroll_root_row_refusal_8616(foreign_block, SECOND_CALL, refusal.root)
        # The row's own stop does not follow the row.
        domain._enroll_root_row_refusal_8616(refusal, FIRST_CALL, refusal.root)
        assert traversal.root_row_refusals == {}
        domain._enroll_root_row_refusal_8616(refusal, SECOND_CALL, refusal.root)
        domain._enroll_root_row_refusal_8616(refusal, SECOND_CALL, refusal.root)
        retained, = traversal.root_row_refusals[id(link.artifact)]
        assert retained.instruction is refusal.instruction and retained.root == refusal.root


def test_a_derivation_refusing_at_the_interior_call_enrolls_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """The census-to-derivation plumbing carries the refused row under the root identity."""
    project, boot, link, child = _world()
    first, _second = _rows(link.artifact)
    record = _record(link, _closure(child))

    def refusing(ctx: object, *args: object, **kwargs: object) -> object:
        ctx.crossing_row = (link.artifact.blocks[0], first, record)
        ctx.first_failure_site = domain.Real16InvocationRefusalSite8616(0x102B, 0x102B, NESTED_CALL)
        return _REFUSAL

    monkeypatch.setattr(domain, "_census_invocation_8616", refusing)
    constructed = _track_constructions(monkeypatch)
    with segment_call_dependency_traversal_scope_8616() as traversal:
        traversal.census_work_limit = 10_000_000
        result, derived = domain._derive_declared_function_entry_domain_8616(
            project, link, SECOND_CALL, boot=boot, boot_recompute=_recompute,
            entry_call_preservations=(record,),
        )
        assert derived.failure is _REFUSAL
        assert derived.refusal_site == domain.Real16InvocationRefusalSite8616(0x102B, 0x102B, NESTED_CALL)
        assert derived.root_row_refusal.instruction is first
        retained, = traversal.root_row_refusals[id(link.artifact)]
        assert retained.instruction is first
        assert retained.proof is record and retained.callee is child
        assert retained.root[0] is project and retained.root[1] is link.artifact
        assert _fresh(project, boot, link, SECOND_CALL, entry_call_preservations=(record,)) is None
        assert constructed == []
        assert result.failure is _REFUSAL
