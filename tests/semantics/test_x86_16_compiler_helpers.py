from __future__ import annotations

import io
import struct
from pathlib import Path
from types import SimpleNamespace

import angr
import pytest

from inertia.cli.project_loading import _build_project
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.bootstrap import apply_x86_16_bootstrap
from inertia.frontend.x86_16.lifter_backend import LifterBackend
from inertia.frontend.x86_16.public_api import VEX_BACKEND
from inertia.postprocess.decompiler_postprocess_stage import _target_is_stack_probe_helper_8616
from inertia.semantics.compiler_helpers import (
    CompilerHelperEvidenceKind8616,
    StackProbeFailureRefusal8616,
    X86_16MscStackProbeFarSimProcedure8616,
    X86_16MscStackProbeSimProcedure8616,
    hook_x86_16_compiler_helper_at_8616,
    hook_x86_16_known_compiler_helpers_8616,
    identify_x86_16_compiler_helper_at_8616,
    is_x86_16_registered_stack_probe_target_8616,
    is_x86_16_stack_probe_evidence_kind_8616,
    is_x86_16_stack_probe_helper_at_8616,
    is_x86_16_stack_probe_name_8616,
    prove_stack_probe_failure_nonreturn_8616,
)

MSC_ANCHKSTK_BYTES = bytes.fromhex("59 8b dc 2b d8 72 0a 3b 1e b6 00 72 04 8b e3 ff e1")
MSC_AFCHKSTK_BYTES = bytes.fromhex("59 5a 8b dc 2b d8 72 0b 3b 1e c6 00 72 05 8b e3 52 51 cb")
MSC_ANLDIV_BYTES = bytes.fromhex(
    "55 8b ec 57 56 53 33 ff 8b 46 06 0b c0 7d 11 47 8b 56 04 f7 d8 f7 da 1d 00 00 89 46 06 89 56 04"
)


def _project_with_memory(code: bytes, *, base: int = 0x1000):
    def _load(addr: int, size: int):
        offset = addr - base
        if offset < 0:
            raise KeyError(addr)
        return code[offset : offset + size]

    return SimpleNamespace(
        arch=SimpleNamespace(name="86_16"),
        loader=SimpleNamespace(memory=SimpleNamespace(load=_load)),
    )


def test_identify_msc_anchkstk_from_binary_bytes_without_sidecars():
    project = _project_with_memory(MSC_ANCHKSTK_BYTES)

    evidence = identify_x86_16_compiler_helper_at_8616(project, 0x1000)

    assert evidence is not None
    assert evidence.kind is CompilerHelperEvidenceKind8616.STACK_PROBE
    assert evidence.name == "aNchkstk"
    assert evidence.pattern_name == "msc_aNchkstk_popcx_sp_ax"
    assert evidence.matched_bytes == len(MSC_ANCHKSTK_BYTES)
    assert is_x86_16_stack_probe_helper_at_8616(project, 0x1000) is True


def test_identify_msc_afchkstk_far_probe_from_binary_bytes_without_sidecars():
    project = _project_with_memory(MSC_AFCHKSTK_BYTES)

    evidence = identify_x86_16_compiler_helper_at_8616(project, 0x1000)

    assert evidence is not None
    assert evidence.kind is CompilerHelperEvidenceKind8616.STACK_PROBE_FAR
    assert evidence.name == "aFchkstk"
    assert evidence.pattern_name == "msc_aFchkstk_popcx_popdx_sp_ax_retf"
    assert evidence.matched_bytes == len(MSC_AFCHKSTK_BYTES)
    assert is_x86_16_stack_probe_helper_at_8616(project, 0x1000) is True
    assert is_x86_16_stack_probe_evidence_kind_8616(evidence.kind) is True
    assert is_x86_16_stack_probe_evidence_kind_8616(CompilerHelperEvidenceKind8616.SIGNED_LONG_DIVIDE) is False


def test_near_probe_diverted_overflow_branch_has_no_helper_evidence() -> None:
    """Near-probe inlining requires branches to bypass every returning write."""
    for branch_index in (6, 12):
        mutated = bytearray(MSC_ANCHKSTK_BYTES)
        mutated[branch_index] = 0
        project = _project_with_memory(bytes(mutated))

        assert identify_x86_16_compiler_helper_at_8616(project, 0x1000) is None


def test_identify_msc_signed_long_divide_from_binary_bytes_without_sidecars() -> None:
    project = _project_with_memory(MSC_ANLDIV_BYTES)

    evidence = identify_x86_16_compiler_helper_at_8616(project, 0x1000)

    assert evidence is not None
    assert evidence.kind is CompilerHelperEvidenceKind8616.SIGNED_LONG_DIVIDE
    assert evidence.name == "aNldiv"
    assert evidence.pattern_name == "msc_aNldiv_signed_dx_ax"
    assert evidence.matched_bytes == len(MSC_ANLDIV_BYTES)
    assert is_x86_16_stack_probe_helper_at_8616(project, 0x1000) is False


def test_identify_stack_probe_through_rebased_original_project_bytes():
    original = _project_with_memory(MSC_ANCHKSTK_BYTES, base=0x11032)
    sliced = _project_with_memory(b"", base=0x1000)
    sliced._inertia_original_project = original
    sliced._inertia_original_linear_delta = 0xF000

    evidence = identify_x86_16_compiler_helper_at_8616(sliced, 0x2032)

    assert evidence is not None
    assert evidence.addr == 0x2032
    assert evidence.kind is CompilerHelperEvidenceKind8616.STACK_PROBE


def test_identify_stack_probe_through_preserved_linked_original_target():
    original = _project_with_memory(MSC_ANCHKSTK_BYTES, base=0x11222)
    sliced = _project_with_memory(b"", base=0x1000)
    sliced._inertia_original_project = original
    sliced._inertia_original_linear_delta = 0xF560

    evidence = identify_x86_16_compiler_helper_at_8616(sliced, 0x11222)

    assert evidence is not None
    assert evidence.addr == 0x11222
    assert evidence.kind is CompilerHelperEvidenceKind8616.STACK_PROBE
    assert evidence.matched_bytes == len(MSC_ANCHKSTK_BYTES)


def test_stack_probe_name_normalization_covers_msc_and_chkstk_spellings():
    assert is_x86_16_stack_probe_name_8616("__aNchkstk") is True
    assert is_x86_16_stack_probe_name_8616("__aFchkstk") is True
    assert is_x86_16_stack_probe_name_8616("_chkstk") is True
    assert is_x86_16_stack_probe_name_8616("__analloca_probe") is True
    assert is_x86_16_stack_probe_name_8616("clock") is False


def test_hook_msc_afchkstk_installs_far_stack_probe_simprocedure():
    hooks: dict[int, object] = {}
    project = _project_with_memory(MSC_AFCHKSTK_BYTES)
    project.is_hooked = lambda addr: addr in hooks
    project.hook = lambda addr, proc: hooks.setdefault(addr, proc)

    evidence = hook_x86_16_compiler_helper_at_8616(project, 0x1000)

    assert evidence is not None
    assert evidence.kind is CompilerHelperEvidenceKind8616.STACK_PROBE_FAR
    assert isinstance(hooks[0x1000], X86_16MscStackProbeFarSimProcedure8616)
    assert not isinstance(hooks[0x1000], X86_16MscStackProbeSimProcedure8616)


def test_scan_hooks_far_stack_probe_helpers_from_main_object():
    hooks: dict[int, object] = {}
    project = _project_with_memory(b"\x90" + MSC_AFCHKSTK_BYTES, base=0x10000)
    project.loader.main_object = SimpleNamespace(min_addr=0x10000, max_addr=0x10000 + len(MSC_AFCHKSTK_BYTES))
    project.is_hooked = lambda addr: addr in hooks
    project.hook = lambda addr, proc: hooks.setdefault(addr, proc)

    evidence = hook_x86_16_known_compiler_helpers_8616(project)

    assert len(evidence) == 1
    assert evidence[0].addr == 0x10001
    assert evidence[0].kind is CompilerHelperEvidenceKind8616.STACK_PROBE_FAR
    assert isinstance(hooks[0x10001], X86_16MscStackProbeFarSimProcedure8616)
    assert is_x86_16_registered_stack_probe_target_8616(project.arch, 0x10001) is True
    assert is_x86_16_registered_stack_probe_target_8616(project.arch, 0x0001) is True


def test_selector_effect_gate_accepts_far_stack_probe_evidence():
    project = _project_with_memory(MSC_AFCHKSTK_BYTES)

    assert _target_is_stack_probe_helper_8616(project, 0x1000, "sub_1000") is True


def test_selector_effect_gate_uses_binary_stack_probe_evidence_without_sidecar_name():
    project = _project_with_memory(MSC_ANCHKSTK_BYTES)

    assert _target_is_stack_probe_helper_8616(project, 0x1000, "sub_1000") is True


def test_hook_msc_anchkstk_installs_stack_probe_simprocedure():
    hooks: dict[int, object] = {}
    project = _project_with_memory(MSC_ANCHKSTK_BYTES)
    project.is_hooked = lambda addr: addr in hooks
    project.hook = lambda addr, proc: hooks.setdefault(addr, proc)

    evidence = hook_x86_16_compiler_helper_at_8616(project, 0x1000)

    assert evidence is not None
    assert evidence.kind is CompilerHelperEvidenceKind8616.STACK_PROBE
    assert isinstance(hooks[0x1000], X86_16MscStackProbeSimProcedure8616)


def test_scan_hooks_known_stack_probe_helpers_from_main_object():
    hooks: dict[int, object] = {}
    project = _project_with_memory(b"\x90\x90" + MSC_ANCHKSTK_BYTES, base=0x10000)
    project.loader.main_object = SimpleNamespace(min_addr=0x10000, max_addr=0x10000 + len(MSC_ANCHKSTK_BYTES) + 1)
    project.is_hooked = lambda addr: addr in hooks
    project.hook = lambda addr, proc: hooks.setdefault(addr, proc)

    evidence = hook_x86_16_known_compiler_helpers_8616(project)

    assert len(evidence) == 1
    assert evidence[0].addr == 0x10002
    assert isinstance(hooks[0x10002], X86_16MscStackProbeSimProcedure8616)
    assert is_x86_16_registered_stack_probe_target_8616(project.arch, 0x10002) is True
    assert is_x86_16_registered_stack_probe_target_8616(project.arch, 0x0002) is True


def _probe_execution(code: bytes, *, hooked: bool, sp: int, ax: int, limit: int):
    """Execute exact probe bytes to return or the first failure-tail instruction."""
    assert VEX_BACKEND is LifterBackend.CYTHON
    apply_x86_16_bootstrap()
    entry = 0x164A
    project = angr.Project(
        io.BytesIO(code),
        main_opts={"backend": "blob", "arch": Arch86_16(), "base_addr": entry, "entry_point": entry},
        auto_load_libs=False,
    )
    if hooked:
        assert hook_x86_16_compiler_helper_at_8616(project, entry) is not None
        assert project.is_hooked(entry)
    state = project.factory.blank_state(
        addr=entry,
        add_options={angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS, angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY},
    )
    state.regs.cs, state.regs.ss, state.regs.ds = 0x100, 0x2000, 0x3000
    state.regs.sp, state.regs.ax, state.regs.flags = sp, ax, 0x602
    far = code == MSC_AFCHKSTK_BYTES
    return_cs = 0x200 if far else 0x100
    frame = b"\x22\x22\x00\x02" if far else b"\x22\x22"
    for offset, value in enumerate(frame):
        state.memory.store(0x20000 + ((sp + offset) & 0xFFFF), value, size=1)
    displacement = 0xC6 if far else 0xB6
    state.memory.store(0x30000 + displacement, limit, size=2, endness="Iend_LE")
    return_linear = (return_cs << 4) + 0x2222
    failure_linear = entry + len(code)
    visited = []
    for _ in range(16):
        result = project.factory.successors(state, opt_level=0)
        successors = result.flat_successors
        assert len(successors) == 1, (state.addr, visited, result, result.all_successors)
        state = successors[0]
        visited.append(state.addr)
        if not entry <= state.addr < failure_linear:
            break
    assert state.addr in {return_linear, failure_linear}, visited
    registers = tuple(
        state.solver.eval(state.registers.load(name))
        for name in ("eip", "ip", "cs", "ss", "ds", "sp", "ax", "bx", "cx", "dx", "flags", "d")
    )
    final_sp = state.solver.eval(state.regs.sp)
    observed_addresses = {
        0x20000 + ((sp + offset) & 0xFFFF) for offset in range(len(frame))
    } | {
        0x20000 + ((final_sp + offset) & 0xFFFF) for offset in range(-4, 4)
    } | {0x30000 + displacement, 0x30001 + displacement}
    memory = tuple(
        (addr, state.solver.eval(state.memory.load(addr, 1)))
        for addr in sorted(observed_addresses)
    )
    return registers, memory, state.addr == failure_linear


@pytest.mark.parametrize("code", [MSC_ANCHKSTK_BYTES, MSC_AFCHKSTK_BYTES], ids=["near", "far"])
@pytest.mark.parametrize(
    ("sp", "ax", "limit", "fails"),
    [(0x8000, 0x20, 0x100, False), (0x100, 0x200, 0, True), (0x8000, 0x20, 0x9000, True), (0xFFFF, 0, 0, False)],
    ids=["return-nonzero-cs", "subtraction-borrow", "below-ds-limit", "wrapped-return-frame"],
)
def test_registered_probe_execution_preserves_native_effects(code, sp, ax, limit, fails):
    """A registered probe must preserve native flags, failure edges and segmented returns."""
    native = _probe_execution(code, hooked=False, sp=sp, ax=ax, limit=limit)
    assert native[2] is fails
    hooked = _probe_execution(code, hooked=True, sp=sp, ax=ax, limit=limit)
    assert hooked == native


# The MS C 5.1 runtime layout of the compiler-coverage suite's BITNBR.EXE, at its
# launch-lane base. Only the bytes the failure-path proof reads are real; every
# other byte is a RET, so a routine the fixture leaves out simply returns.
MSC_RUNTIME_HANDLER = bytes.fromhex("50 e87b01 e8fd03 b8ff00 50 ff164600")
MSC_RUNTIME_EXIT = bytes.fromhex(
    "55 8bec befe00 bffe00 e86600 befe00 bffe00 e86c00 e8b900 0bc0 740b 837e0400 7505 c74604ff00"
    " b90f00 bb0500 f687c20001 7404 b43e cd21 43 e2f2 e80700 8b4604 b44c cd21"
)
MSC_RUNTIME_PROBE = bytes.fromhex("59 8b dc 2b d8 72 0a 3b 1e ec 00 72 04 8b e3 ff e1")
MSC_RUNTIME_BASE = 0x1100

# The startup's own bytes: the DOS version check, then the count of paragraphs from the load
# module to the data and stack group (BITNBR.EXE's 0x70) loaded into DI and moved into SS.
MSC_RUNTIME_STARTUP = bytes.fromhex("b4 30 cd 21 3c 02 73 01 cd 20 bf 70 00 8e d7")
MSC_RUNTIME_ENTRY = 0x12E0

# The divide-by-zero entry's store into the exit slot: it names the routine at 0x1500.
MSC_SLOT_STORE = bytes.fromhex("36 c7 06 46 00 00 04")
MSC_TERMINATING_ROUTINE = bytes.fromhex("b4 4c cd 21")


def _runtime_exit_image(
    *, handler: bytes = MSC_RUNTIME_HANDLER, exit_routine: bytes = MSC_RUNTIME_EXIT,
    tail: bytes = bytes.fromhex("33 c0 e9 45 fe"), pointer: bytes = bytes.fromhex("6f 03"),
    startup: bytes | None = MSC_RUNTIME_STARTUP, extra: tuple[tuple[int, bytes], ...] = (),
) -> bytes:
    """Place the startup, the handler, the exit routine, the probe with its failure tail and the exit pointer."""
    image = bytearray(b"\xc3" * 0x8D7)

    def place(address: int, code: bytes) -> None:
        start = address - MSC_RUNTIME_BASE
        image[start:start + len(code)] = code

    if startup is not None:
        place(MSC_RUNTIME_ENTRY, startup)
    place(0x1385, handler)
    place(0x146F, exit_routine)
    place(0x152A, MSC_RUNTIME_PROBE + tail)
    for address, code in extra:
        place(address, code)
    place(0x1846, pointer)
    return bytes(image)


class _WeakProject:
    """A stub project that can be weakly referenced, as an angr project can."""

    def __init__(self, stub: SimpleNamespace, entry: int | None) -> None:
        """Keep the architecture, loader and entry views of a namespace stub."""
        self.arch = stub.arch
        self.loader = stub.loader
        self.entry = entry


def _loaded_image(
    code: bytes, *, base: int = MSC_RUNTIME_BASE, entry: int | None = MSC_RUNTIME_ENTRY,
) -> _WeakProject:
    """Stub one loaded object: its bytes, the address range the loader reports and its entry."""
    project = _project_with_memory(code, base=base)
    project.loader.main_object = SimpleNamespace(min_addr=base, max_addr=base + len(code) - 1)
    return _WeakProject(project, entry)


def _failure_proof(
    code: bytes, return_addr: int = 0x1203, *, base: int = MSC_RUNTIME_BASE,
    entry: int | None = MSC_RUNTIME_ENTRY,
):
    """Prove the failure path of the probe at its BITNBR.EXE address."""
    project = _loaded_image(code, base=base, entry=entry)
    return prove_stack_probe_failure_nonreturn_8616(project, 0x152A, return_addr)


def _mz_executable(load_module: bytes, relocations: tuple[tuple[int, int], ...]) -> bytes:
    """Wrap a load module in an MZ header that enters at the module's startup code."""
    header = bytearray(0x40)
    header[0:2] = b"MZ"
    struct.pack_into("<H", header, 0x02, len(load_module) % 512 or 512)
    struct.pack_into("<H", header, 0x04, (len(load_module) + 511) // 512)
    struct.pack_into("<H", header, 0x06, len(relocations))
    struct.pack_into("<H", header, 0x08, 4)
    cs, ip = divmod(MSC_RUNTIME_ENTRY - MSC_RUNTIME_BASE, 16)
    struct.pack_into("<HH", header, 0x14, ip, cs)
    struct.pack_into("<H", header, 0x18, 0x1E)
    for index, (offset, segment) in enumerate(relocations):
        struct.pack_into("<HH", header, 0x1E + 4 * index, offset, segment)
    return bytes(header) + load_module


def test_msc_runtime_exit_chain_proves_the_failure_path_cannot_return() -> None:
    """Every path from the failure head ends at the DOS terminate call of the exit routine."""
    proof = _failure_proof(_runtime_exit_image())

    assert proof.proven
    assert proof.refusal is None
    assert proof.helper_addr == 0x152A
    assert proof.failure_addr == 0x153B
    assert proof.exit_addr == 0x146F
    assert proof.exit_pointer_addr == 0x1846
    assert proof.terminal_addrs == (0x14B2,)
    assert proof.instruction_count > 0


def test_failure_path_proof_is_cached_for_an_unchanged_project() -> None:
    """The proof reads bytes only, so one project answers the same request with the same object."""
    project = _loaded_image(_runtime_exit_image())

    assert prove_stack_probe_failure_nonreturn_8616(project, 0x152A, 0x1203) is (
        prove_stack_probe_failure_nonreturn_8616(project, 0x152A, 0x1203)
    )
    assert prove_stack_probe_failure_nonreturn_8616(project, 0x152A, 0x1119) is not (
        prove_stack_probe_failure_nonreturn_8616(project, 0x152A, 0x1203)
    )


def test_failure_path_refuses_a_tail_that_jumps_through_cx() -> None:
    """The returning-tail control keeps its pattern identity and gets no proof."""
    proof = _failure_proof(_runtime_exit_image(tail=bytes.fromhex("33 c0 ff e1")))

    assert not proof.proven
    assert proof.refusal is StackProbeFailureRefusal8616.INDIRECT_JUMP


def test_failure_path_refuses_a_handler_that_returns() -> None:
    """A handler that comes back with RET may reach the caller's continuation."""
    proof = _failure_proof(_runtime_exit_image(handler=bytes.fromhex("50 c3")))

    assert not proof.proven
    assert proof.refusal is StackProbeFailureRefusal8616.RETURNS


def test_failure_path_refuses_a_handler_that_reaches_the_return_address() -> None:
    """A direct jump into the caller's continuation is the return this proof must exclude."""
    proof = _failure_proof(_runtime_exit_image(handler=bytes.fromhex("e9 7b fe")))

    assert not proof.proven
    assert proof.refusal is StackProbeFailureRefusal8616.RETURN_ADDRESS_REACHED


@pytest.mark.parametrize(
    "exit_routine",
    [
        bytes.fromhex("55 8bec c3"),
        bytes.fromhex("55 8bec b4 30 cd 21 c3"),
    ],
    ids=["returns", "returning-dos-service"],
)
def test_failure_path_refuses_an_exit_pointer_that_does_not_end_the_program(exit_routine: bytes) -> None:
    """An unresolved pointer leaves the handler to continue into what follows the call."""
    proof = _failure_proof(_runtime_exit_image(exit_routine=exit_routine))

    assert not proof.proven
    assert proof.refusal is StackProbeFailureRefusal8616.RETURNS
    assert proof.exit_addr is None


def test_failure_path_follows_a_pointer_to_a_routine_ending_in_int_20h() -> None:
    """INT 20h ends a DOS program like INT 21h AH=4Ch does."""
    proof = _failure_proof(_runtime_exit_image(exit_routine=bytes.fromhex("55 8bec cd 20")))

    assert proof.proven
    assert proof.terminal_addrs == (0x1472,)


@pytest.mark.parametrize(
    ("startup", "proven"),
    [
        (MSC_RUNTIME_STARTUP, True),
        (bytes.fromhex("b8 70 00 b3 05 8e d0"), True),
        (bytes.fromhex("bf 70 00 eb 03 2b fb 90 8e d7"), True),
        (bytes.fromhex("b8 70 00 b0 05 8e d0"), False),
        (bytes.fromhex("bf 70 00 2b fb 8e d7"), False),
        (bytes.fromhex("bf 70 00 8b fe 8e d7"), False),
        (bytes.fromhex("bf 75 00 8e d7"), False),
        (bytes.fromhex("b4 30 cd 21 c3"), False),
        (None, False),
    ],
    ids=[
        "mov-di-group", "mov-ax-group-bl-kept", "jump-over-a-write", "al-changes-ax", "sub-di-di",
        "mov-di-si", "another-group", "no-stack-group", "no-startup",
    ],
)
def test_failure_path_pins_the_exit_slot_to_the_group_the_entry_code_loads(startup: bytes | None, proven: bool) -> None:
    """The exit pointer lives where the entry code put the stack group; nothing else places it."""
    proof = _failure_proof(_runtime_exit_image(startup=startup))

    assert proof.proven is proven
    assert (proof.exit_pointer_addr == 0x1846) is proven


def test_failure_path_reads_a_relocated_group_word_as_an_absolute_segment(tmp_path: Path) -> None:
    """The MZ loader adds its load segment to a relocation site; the slot then follows from that segment.

    A word outside the relocation table is not adjusted: the same bytes then
    keep a link-time value, a count of paragraphs from the load module, which
    does not place the slot inside the image.
    """
    word = MSC_RUNTIME_ENTRY + 11 - MSC_RUNTIME_BASE
    exe = tmp_path / "runtime.exe"
    exe.write_bytes(_mz_executable(_runtime_exit_image(), ((word, 0),)))
    project = _build_project(exe, force_blob=False, base_addr=MSC_RUNTIME_BASE, entry_point=0, base_addr_is_linear=True)
    proof = prove_stack_probe_failure_nonreturn_8616(project, 0x152A, 0x1203)

    assert proof.proven
    assert proof.exit_pointer_addr == 0x1846

    # A word outside the table keeps its link-time value: 0x180 paragraphs from the image is not the group.
    exe.write_bytes(_mz_executable(_runtime_exit_image(startup=MSC_RUNTIME_STARTUP[:11] + bytes.fromhex("80 01") + MSC_RUNTIME_STARTUP[13:]), ()))
    project = _build_project(exe, force_blob=False, base_addr=MSC_RUNTIME_BASE, entry_point=0, base_addr_is_linear=True)
    assert not prove_stack_probe_failure_nonreturn_8616(project, 0x152A, 0x1203).proven


def test_failure_path_proves_every_value_the_image_puts_in_the_exit_slot() -> None:
    """The divide-by-zero entry stores another exit routine; that routine must end the program too."""
    proof = _failure_proof(_runtime_exit_image(extra=((0x1510, MSC_SLOT_STORE), (0x1500, MSC_TERMINATING_ROUTINE))))

    assert proof.proven
    assert proof.exit_addrs == ((0x146F, 0x1846), (0x1500, 0x1846))


def test_failure_path_refuses_a_stored_exit_that_returns() -> None:
    """A stored routine that comes back leaves the handler to continue after its call."""
    proof = _failure_proof(_runtime_exit_image(extra=((0x1510, MSC_SLOT_STORE), (0x1500, b"\xc3"))))

    assert not proof.proven
    assert proof.refusal is StackProbeFailureRefusal8616.RETURNS
    assert proof.exit_addr is None


@pytest.mark.parametrize(
    "write",
    [
        bytes.fromhex("89 1e 46 00"),
        bytes.fromhex("c6 06 46 00 05"),
        bytes.fromhex("36 a3 46 00"),
        bytes.fromhex("87 1e 46 00"),
        bytes.fromhex("36 ff 0e 46 00"),
    ],
    ids=["register-store", "byte-store", "accumulator-store", "exchange", "read-modify-write"],
)
def test_failure_path_refuses_a_slot_written_from_a_register(write: bytes) -> None:
    """A value the proof cannot name leaves the exit pointer unresolved."""
    proof = _failure_proof(_runtime_exit_image(extra=((0x1510, write),)))

    assert not proof.proven
    assert proof.refusal is StackProbeFailureRefusal8616.RETURNS
    assert proof.exit_addr is None


def test_failure_path_reads_of_the_exit_slot_are_not_writes() -> None:
    """Instructions that only address the slot leave the values the proof has to cover."""
    reads = bytes.fromhex("a1 46 00 8b 1e 46 00 03 06 46 00 ff 16 46 00")

    proof = _failure_proof(_runtime_exit_image(extra=((0x1510, reads),)))

    assert proof.proven
    assert proof.exit_addrs == ((0x146F, 0x1846),)


def test_failure_path_accepts_a_closed_failure_cycle() -> None:
    """A tail that jumps to itself never reaches the caller either."""
    proof = _failure_proof(_runtime_exit_image(tail=bytes.fromhex("eb fe")))

    assert proof.proven
    assert proof.refusal is None
    assert proof.exit_addr is None
    assert proof.terminal_addrs == ()


def test_failure_path_refuses_a_missing_failure_tail() -> None:
    """The RET that follows a probe without its tail may reach the caller's continuation."""
    proof = _failure_proof(_runtime_exit_image(tail=b""))

    assert not proof.proven
    assert proof.refusal is StackProbeFailureRefusal8616.RETURNS


def test_failure_path_of_an_unregistered_helper_is_refused() -> None:
    """Nothing but the registered near-probe pattern enters the proof."""
    image = _runtime_exit_image()
    probe = 0x152A - MSC_RUNTIME_BASE
    image = image[:probe] + b"\x90" * len(MSC_RUNTIME_PROBE) + image[probe + len(MSC_RUNTIME_PROBE):]
    proof = _failure_proof(image)

    assert not proof.proven
    assert proof.refusal is StackProbeFailureRefusal8616.NOT_NEAR_PROBE


def test_failure_path_without_a_bound_object_range_cannot_project_the_failure_jump() -> None:
    """With no loaded-object range the code segment is unbound and the failure jump wraps under some CS."""
    project = _project_with_memory(_runtime_exit_image(), base=MSC_RUNTIME_BASE)
    proof = prove_stack_probe_failure_nonreturn_8616(project, 0x152A, 0x1203)

    assert not proof.proven
    assert proof.refusal is StackProbeFailureRefusal8616.UNSUPPORTED_CONTROL


def test_failure_path_refuses_a_non_int_helper_address() -> None:
    """An untyped helper address is a typed refusal, never an exception."""
    proof = prove_stack_probe_failure_nonreturn_8616(_loaded_image(_runtime_exit_image()), None, 0x1203)

    assert not proof.proven
    assert proof.refusal is StackProbeFailureRefusal8616.NOT_NEAR_PROBE
