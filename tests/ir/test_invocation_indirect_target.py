"""A real bounded CS table stays conditional on its caller and memory."""

import hashlib
import io
from dataclasses import replace

import angr
import pytest

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.declared_function_entry import DeclaredEntryMemory8616, admit_declared_function_entry_8616
from inertia.frontend.x86_16.frontend_direct_callsite_index import build_boundary_direct_callsite_index_8616
from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
from inertia.ir import invocation_indirect_target as owner
from inertia.ir import real16_invocation_domain as census
from inertia.ir.invocation_indirect_target import discover_invocation_indirect_target_8616
from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616
from tests.ir.test_declared_function_entry_domain import _recompute, _world
from tools.dosunit.runtime.real16_program_boot import program_from_mz_bytes
from tools.dosunit.runtime.real16_replay_model import LinearRange

pytestmark = pytest.mark.decompiler

SWITCH = bytes.fromhex(
    "558bec8b56048bda83fb037719d1e32effa73903"
    "b80a00eb148bc2051400ebf78bc2d1e0ebf1"
    "8bc205fbffebea5dc31e03230323032a03"
)


def _switch_world(argument: int, *, known_argument: bool = True, probe: bytes = b"", helper: int = 0x1100,
                  twice: bool = False, loop: bool = False, switch: bytes | None = None):
    """Build one image holding a declared caller and the guarded CS switch table."""
    _, original, old = _world()
    setup = b"\xb8" + argument.to_bytes(2, "little") if known_argument else bytes.fromhex("a10008")
    caller = setup + bytes.fromhex("50e8e30259c3")
    image = bytearray(0x370 if probe else 0x350)
    image[:2] = bytes.fromhex("0f0b")
    if twice or loop:
        caller = (bytes.fromhex("be000056e8e302594683fe0472f5c3") if loop
                  else setup + bytes.fromhex("50e8e3025950e8de0259c3"))
        image[0x6d:0x70] = bytes.fromhex("e8b0ff")
    image[0x20:0x20 + len(caller)] = caller
    image[0x70] = 0xC3
    if switch is None:
        switch = SWITCH
    if len(switch) != len(SWITCH):
        raise ValueError("Switch substitution must preserve code and table ranges")
    image[0x30A:0x30A + len(switch)] = switch
    if probe:
        image[0x304:0x30A] = bytes.fromhex("b80000e8") + (helper - 0x130A).to_bytes(2, "little", signed=True)
        offset = helper - 0x1000
        image[offset:offset + len(probe)] = probe
    header = bytearray(original.source[:32])
    length = len(header) + len(image)
    header[2:4] = (length % 512).to_bytes(2, "little")
    header[4:6] = ((length + 511) // 512).to_bytes(2, "little")
    header[12:14] = (0x500).to_bytes(2, "little")
    environment = replace(original.environment, allocation=bytes(0x5000))
    boot = program_from_mz_bytes(bytes(header + image), environment, code_ranges=(
        LinearRange(0x1000, 2), LinearRange(0x1020, len(caller)), LinearRange(0x1070, 1),
        *((LinearRange(helper, len(probe)), LinearRange(0x1304, 53)) if probe else (LinearRange(0x130A, 47),)),
    ))
    module = boot.image.chunks[0][1]
    project = angr.Project(io.BytesIO(module), main_opts={
        "backend": "blob", "arch": Arch86_16(), "base_addr": 0x1000, "entry_point": 0x1000,
    }, auto_load_libs=False)
    return project, boot, old, caller, module, census.declared_environment_digest_8616(environment)


def _fixture(argument: int, *, table: bool = True, known_argument: bool = True, switch: bytes | None = None):
    """Declare a genuine CALL prefix, without declaring callee effects."""
    project, boot, old, caller, module, digest = _switch_world(argument, known_argument=known_argument, switch=switch)
    boundary = exact_function_range_boundary_8616(project, 0x1020, 0x1020 + len(caller))
    assert boundary is not None
    artifact = census.real16_native_census_import_8616(project, boundary)
    assert artifact is not None
    spec = replace(
        old.admission.spec, source_sha256=hashlib.sha256(boot.source).hexdigest(),
        relocated_sha256=hashlib.sha256(module).hexdigest(),
        native_sha256=hashlib.sha256(caller).hexdigest(), environment_sha256=digest,
        range_end=0x1020 + len(caller), registers=(("ds", 0x100), ("sp", 0x80), ("ss", 0x200)),
        memory=(DeclaredEntryMemory8616(0x2080, bytes.fromhex("7000")),
                *((DeclaredEntryMemory8616(0x1339, SWITCH[-8:]),) if table else ())),
    )
    admission = admit_declared_function_entry_8616(
        spec, source=boot.source, loaded_module=module, environment_sha256=digest,
    )
    link = census.DeclaredFunctionEntryLink8616(admission, artifact, boundary)
    invocation = census.prove_real16_declared_function_entry_domain_8616(
        project, link, 0x1024, boot=boot, boot_recompute=_recompute,
    )
    assert invocation.complete, invocation.failure
    index = build_boundary_direct_callsite_index_8616(
        boundary, direct_target_resolver=lambda instruction: resolve_direct_call_target_from_instruction_8616(project, instruction),
    )
    return invocation, index.for_target(0x130A)[0]


@pytest.mark.parametrize("argument,target", [(0, 0x131E), (1, 0x1323), (2, 0x1323), (3, 0x132A)])
def test_native_table_singleton_from_declared_prefix(argument: int, target: int) -> None:
    invocation, decoded = _fixture(argument)
    result = discover_invocation_indirect_target_8616(invocation, decoded)
    assert result is not None
    assert result.target == target
    assert result.invocation is invocation
    assert result.instruction_addr == 0x1319


@pytest.mark.parametrize("mutation", ["missing_table", "native", "scope", "table", "default", "unknown_index", "foreign_call"])
def test_unknown_or_mutated_premise_never_supplies_table_target(mutation: str) -> None:
    invocation, decoded = _fixture(
        4 if mutation == "default" else 2, table=mutation != "missing_table",
        known_argument=mutation != "unknown_index",
    )
    if mutation == "native":
        invocation.project.loader.memory.store(0x1319, b"\x90")
    elif mutation == "scope":
        object.__setattr__(invocation, "failure_count", 1)
    elif mutation == "table":
        invocation.project.loader.memory.store(0x133D, b"\xff")
    elif mutation == "foreign_call":
        decoded = replace(decoded, callsite_addr=decoded.callsite_addr + 1)
    assert discover_invocation_indirect_target_8616(invocation, decoded) is None


def test_replaced_native_import_producer_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    invocation, decoded = _fixture(2)

    def replaced(*args: object, **kwargs: object) -> object:
        raise AssertionError("substituted producer must not execute")

    monkeypatch.setattr(owner, "_block_to_ir", replaced)
    assert discover_invocation_indirect_target_8616(invocation, decoded) is None


@pytest.mark.parametrize("mutation", ["native", "seed"])
def test_mutation_during_final_invocation_replay_refuses(monkeypatch: pytest.MonkeyPatch, mutation: str) -> None:
    """A successful replay Boolean does not protect an earlier captured value."""
    invocation, decoded = _fixture(2)
    original = census.Real16InvocationDomain8616.complete.fget
    assert original is not None
    replays = 0
    mutate_at = None

    def complete(self):
        nonlocal replays
        result = original(self)
        if self is not invocation:
            return result
        replays += 1
        if replays == mutate_at:
            assert result
            if mutation == "native":
                self.project.loader.memory.store(0x1319, b"\x90")
            else:
                object.__setattr__(self, "callsite_call_state", (("cs", 0x100), ("ss", 0x200)))
        return result

    monkeypatch.setattr(census.Real16InvocationDomain8616, "complete", property(complete))
    # Cython does not create a Python caller frame. Locate the last
    # successful replay on the same intact input, including inner checks.
    assert discover_invocation_indirect_target_8616(invocation, decoded) is not None
    assert replays >= 2
    mutate_at = replays
    replays = 0
    assert discover_invocation_indirect_target_8616(invocation, decoded) is None
    assert replays == mutate_at


@pytest.mark.parametrize("offset", [0x200, 0x20, 0x30A, 0x312, 0x321])
def test_image_spill_protects_caller_current_future_and_destination_bytes(offset: int) -> None:
    """Only the non-code slot can carry a target across two fetched blocks."""
    code = b"\xc7\x06" + offset.to_bytes(2, "little") + bytes.fromhex("2003 eb00 ff26")
    code += offset.to_bytes(2, "little")
    switch = code.ljust(0x16, b"\x90") + bytes.fromhex("40 c3")
    invocation, decoded = _fixture(2, switch=switch.ljust(len(SWITCH), b"\x90"))
    result = discover_invocation_indirect_target_8616(invocation, decoded)
    if offset == 0x200:
        assert result is not None and result.target == 0x1320
    else:
        assert result is None


def test_image_spill_pop_keeps_actual_near_return_target() -> None:
    """The callee pops the imported CALL frame and dispatches through the saved word."""
    switch = bytes.fromhex("8f060002 ff260002").ljust(len(SWITCH), b"\x90")
    invocation, decoded = _fixture(2, switch=switch)
    result = discover_invocation_indirect_target_8616(invocation, decoded)
    assert result is not None
    assert result.target == 0x1027
    assert result.instruction_addr == 0x130E


def test_image_spill_scan_boundary_is_not_an_indirect_target() -> None:
    """A native block split before REP cannot discharge the pending dispatch."""
    switch = bytes.fromhex("8f060002 bf0000 f2ae ff260002").ljust(len(SWITCH), b"\x90")
    invocation, decoded = _fixture(2, switch=switch)
    result = discover_invocation_indirect_target_8616(invocation, decoded)
    assert result is None  # No initial CX or ES to prove the scan.


def test_image_spill_crosses_bound_zero_count_scan() -> None:
    """A zero-count REP needs no ES bytes and preserves the saved return."""
    switch = bytes.fromhex("8f060002 b90000 f2ae ff260002").ljust(len(SWITCH), b"\x90")
    invocation, decoded = _fixture(2, switch=switch)
    result = discover_invocation_indirect_target_8616(invocation, decoded)
    assert result is not None
    assert (result.instruction_addr, result.target) == (0x1313, 0x1027)


def test_image_spill_scan_transports_the_proven_destination_index() -> None:
    """Read the two saved IP bytes with REPNE SCASB, then jump through DI minus two."""
    code = bytes.fromhex("8f060002 8cd8 8ec0 31c0 bf0002 b90200 fc f2ae ff65fe")
    invocation, decoded = _fixture(2, switch=code.ljust(len(SWITCH), b"\x90"))
    result = discover_invocation_indirect_target_8616(invocation, decoded)
    assert result is not None
    assert result.target == 0x1027


@pytest.mark.parametrize("count", [3, 0])
def test_image_spill_replays_only_bounded_known_iterations(count: int) -> None:
    """A known finite counter may revisit the copy block within the existing walk budget."""
    code = bytes.fromhex("8f060002 b9") + count.to_bytes(2, "little") + bytes.fromhex("43 49 75fc ff260002")
    invocation, decoded = _fixture(2, switch=code.ljust(len(SWITCH), b"\x90"))
    result = discover_invocation_indirect_target_8616(invocation, decoded)
    if count:
        assert result is not None and result.target == 0x1027
    else:
        assert result is None


@pytest.mark.parametrize("middle, intact", [
    ("", True),
    ("c606020200", True),  # An adjacent store does not touch either byte.
    ("c70600022700", False),  # Identical word, different producer.
    ("c606010200", False),  # The high byte was already zero.
    ("8cd8 8ec0 26c606000227", False),  # ES aliases the saved low byte.
    ("8cd8 8ec0 31c0 bf0002 b90200 fc f2ae", True),
])
def test_return_word_requires_an_intact_first_pop(middle: str, intact: bool) -> None:
    """A singleton destination alone cannot certify a transported CALL return."""
    code = bytes.fromhex("8f060002 " + middle + " ff260002")
    invocation, decoded = _fixture(2, switch=code.ljust(len(SWITCH), b"\x90"))
    edge = discover_invocation_indirect_target_8616(invocation, decoded)
    assert edge is not None and edge.target == 0x1027
    spill = edge.return_spill
    if intact:
        assert spill is not None
        assert (spill.segment, spill.offset) == (0x100, 0x200)
        assert spill.exit_sp == dict(invocation.callsite_call_state)["sp"] + 2
    else:
        assert spill is None


@pytest.mark.parametrize("join", ["", "31c0 7401 90"])
def test_return_word_candidate_stops_before_caller_and_keeps_raw_jump(join: str) -> None:
    """The scope-dependent spill yields an import obligation, never universal coverage."""
    from inertia.frontend.x86_16 import frontend_function_boundary as frontend
    from inertia.frontend.x86_16.frontend_near_return_continuation import prove_near_call_frame_premise_8616
    from inertia.ir.vex_import import raw_x86_16_function_bundle_8616

    code = bytes.fromhex("8f060002 8cd8 8ed8 83ec02 " + join + " ff260002")
    invocation, _ = _fixture(2, switch=code.ljust(len(SWITCH), b"\x90"))
    project = invocation.project
    _, caller = census._retained_parent_census_surface_8616(invocation)
    index = build_boundary_direct_callsite_index_8616(
        caller, direct_target_resolver=lambda row: resolve_direct_call_target_from_instruction_8616(project, row),
    )
    decoded = index.for_target(0x130A)[0]
    premise = prove_near_call_frame_premise_8616(decoded, index, 0x130A)
    assert premise is not None
    discovery = discover_invocation_indirect_target_8616(invocation, decoded)
    assert discovery is not None and discovery.return_spill is not None
    assert discovery.return_spill.exit_sp == dict(invocation.callsite_call_state)["sp"]
    edge = discovery.boundary_edge(premise)
    assert isinstance(edge, frontend.ConditionalReturnEdge8616)
    assert frontend.mapped_entry_function_boundary_8616(project, 0x130A, premise=premise) is None

    def bound(candidate, frame):
        return frontend.mapped_entry_function_boundary_8616(
            project, 0x130A, premise=frame, conditional_edges=(candidate,),
        )

    assert bound(edge, None) is None
    assert bound(replace(edge, instruction_addr=edge.instruction_addr + 1), premise) is None
    assert bound(replace(edge, target_addr=0x1028), premise) is None
    boundary = bound(edge, premise)
    assert boundary is not None
    assert edge.block_addr in boundary.block_addrs_set and 0x1027 not in boundary.block_addrs_set
    assert not any(src == edge.block_addr for src, _ in boundary.successor_edges)
    assert boundary.near_return_continuations is None
    raw = raw_x86_16_function_bundle_8616(project, boundary).artifact
    block, = [block for block in raw.blocks if block.addr == edge.block_addr]
    assert block.instrs[-1].op == "JMP"
    assert block.refusals and raw.refusals
