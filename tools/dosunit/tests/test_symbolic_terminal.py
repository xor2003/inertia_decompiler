"""Focused M5 slice tests: symbolic terminal-service comparison on native bytes.

Every case builds actual MZ or PE32 serialized bytes and declared
environments, traces both lanes with ``symbolic_terminal``, and checks typed
verdicts — never concrete replay agreement — plus complete fact counters.
"""

from __future__ import annotations

import struct
import subprocess
import sys
from dataclasses import replace

import pytest

import tools.dosunit.compare.symbolic_terminal as ST
from inertia.frontend.real16_dosbox_entry_policy import DosBoxInt21EntryPolicy8616
from inertia.frontend.real16_dosbox_parent_return import DosboxParentReturn, DosboxParentStackSnapshot
from inertia.frontend.real16_dosbox_resize import DosboxMcbEntry, DosboxResizePolicy
from tools.dosunit.reporting.proof_public_domain import OutcomeAdmission
from tools.dosunit.runtime.flat32_memory_permissions import DeclaredAccess
from tools.dosunit.runtime.pe32_program_boot import PeProgramEnvironment, PeProgramMemory
from tools.dosunit.runtime.real16_program_boot import ProgramEnvironment, program_from_mz_bytes
from tools.dosunit.runtime.real16_program_memory import InitialMemoryRegion
from tools.dosunit.runtime.real16_program_model import (
    ProgramAgreement,
    ProgramEventKind,
    ProgramStatus,
    compare_programs,
)
from tools.dosunit.runtime.real16_program_replay import replay_program
from tools.dosunit.runtime.real16_program_vectors import VectorPolicy
from tools.dosunit.runtime.real16_program_version import VersionPolicy
from tools.dosunit.runtime.real16_replay_model import SegOffset

ENTRY = 0x401000
EXIT = 0x70000000
STACK = 0x10001000


def mz(code: bytes, *, entry_ip: int = 0, stack_sp: int = 0x1000) -> bytes:
    """Build a real MZ executable whose load module is exactly ``code``."""
    header = bytearray(64)
    size = len(header) + len(code)
    header[:2] = b"MZ"
    for offset, value in ((2, size % 512), (4, (size + 511) // 512), (8, 4),
                          (12, 0x400), (16, stack_sp), (20, entry_ip), (24, 0x1C)):
        header[offset:offset + 2] = value.to_bytes(2, "little")
    return bytes(header) + code


def dos_environment() -> ProgramEnvironment:
    """The declared DOS arena and register file used by every real16 lane."""
    arena = bytearray(b"\xA5" * 0x2000)
    arena[:2] = b"\xCD\x20"
    arena[2:4] = (0x1200).to_bytes(2, "little")
    arena[0x200] = 3
    values = tuple((name, 0) for name in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"))
    return ProgramEnvironment(0x1000, bytes(arena), (*values, ("eflags", 2)), 0, 0)


def pe32_bytes(code: bytes) -> bytes:
    """Construct a real i386 PE whose virtual section ends at the last code byte."""
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x14C, 1, 0, 0, 0, 0xE0, 0x102)
    struct.pack_into("<H", data, 0x98, 0x10B)
    for offset, value in ((4, 0x200), (16, 0x1000), (20, 0x1000), (28, 0x400000),
                          (32, 0x1000), (36, 0x200), (56, 0x2000), (60, 0x200),
                          (72, 0x100000), (76, 0x1000), (80, 0x100000), (84, 0x1000), (92, 16)):
        struct.pack_into("<I", data, 0x98 + offset, value)
    struct.pack_into("<H", data, 0x98 + 68, 3)
    struct.pack_into("<8sIIIIIIHHI", data, 0x178, b".text\0\0\0", len(code), 0x1000,
                     0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    data[0x200:0x200 + len(code)] = code
    return bytes(data)


def pe_environment() -> PeProgramEnvironment:
    """The declared flat32 register file, stack allocation and exit gateway."""
    values = tuple((name, STACK if name == "esp" else 2 if name == "eflags" else 0)
                   for name in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eflags"))
    memory = PeProgramMemory(
        STACK - 0x1000, b"\xa5" * 0x2000, DeclaredAccess.READ | DeclaredAccess.WRITE
    )
    return PeProgramEnvironment(values, (memory,), EXIT)


def exit_code(value: int = 0x12345678, prefix: bytes = b"") -> bytes:
    """A stdcall-shaped exit call: ``push imm32; call <declared gateway>``."""
    pushed = prefix + b"\x68" + struct.pack("<I", value)
    return pushed + b"\xe8" + struct.pack("<i", EXIT - (ENTRY + len(pushed) + 5))


def compare_mz(
    oracle: bytes, candidate: bytes, *, environment: ProgramEnvironment | None = None
) -> ST.TerminalComparison:
    """Compare two real16 programs under one declared environment."""
    environment = environment or dos_environment()
    return ST.compare_symbolic_terminals(
        mz(oracle), environment, mz(candidate), environment
    )


def compare_pe(
    oracle: bytes, candidate: bytes, *, environment: PeProgramEnvironment | None = None
) -> ST.TerminalComparison:
    """Compare two flat32 programs under one declared environment."""
    environment = environment or pe_environment()
    return ST.compare_symbolic_terminals(
        pe32_bytes(oracle), environment, pe32_bytes(candidate), environment
    )


# ---------------------------------------------------------------------------
# Real16 DOS INT21/AH4C positives
# ---------------------------------------------------------------------------


def test_mz_terminal_trace_registers_real16_lifter_in_a_fresh_process() -> None:
    result = subprocess.run(
        [sys.executable, "-c", """
from tools.dosunit.compare.symbolic_terminal import trace_real16_terminal, verify_terminal_trace
from tools.dosunit.tests.test_symbolic_terminal import dos_environment, mz

trace = trace_real16_terminal(mz(bytes.fromhex("b8074ccd21")), dos_environment())
assert verify_terminal_trace(trace) is None
"""],
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr


def test_mz_terminal_trace_follows_a_checked_near_call_and_return() -> None:
    trace = ST.trace_real16_terminal(
        mz(bytes.fromhex("e80500 b8074ccd21 b93412c3")), dos_environment(),
    )
    entry = trace.blocks[0].address
    assert [(block.address - entry, block.jumpkind) for block in trace.blocks] == [
        (0, "Ijk_Call"), (8, "Ijk_Ret"), (3, "Ijk_Call"),
    ]
    assert ST.verify_terminal_trace(trace) is None


def test_mz_terminal_trace_refuses_a_rewritten_return_address() -> None:
    with pytest.raises(ST.TerminalRefusal) as caught:
        ST.trace_real16_terminal(
            mz(bytes.fromhex("e80500 b8074ccd21 8becc746000500c3")),
            dos_environment(),
        )
    assert caught.value.kind is ST.TerminalRefusalKind.RETURN_NOT_TERMINAL


@pytest.mark.parametrize(
    ("helper", "accepted"),
    (("59 ffe1", True), ("83c402 b90b00 ffe1", False), ("59 b90b00 ffe1", False)),
)
def test_mz_terminal_near_indirect_return_requires_the_saved_stack_word(helper: str, accepted: bool) -> None:
    """Only a tracked value consumed from the CALL slot closes its frame."""
    prefix = bytes.fromhex("e80500 b8074ccd21 e80100 c3")
    program = mz(prefix + bytes.fromhex(helper))
    if accepted:
        trace = ST.trace_real16_terminal(program, dos_environment())
        assert ST.verify_terminal_trace(trace) is None
    else:
        with pytest.raises(ST.TerminalRefusal) as caught:
            ST.trace_real16_terminal(program, dos_environment())
        assert caught.value.kind is ST.TerminalRefusalKind.RETURN_NOT_TERMINAL


def test_mz_terminal_trace_accepts_process_exit_inside_a_near_call() -> None:
    trace = ST.trace_real16_terminal(
        mz(bytes.fromhex("e80500 b8004ccd21 b8074ccd21")), dos_environment(),
    )
    entry = trace.blocks[0].address
    assert [block.address - entry for block in trace.blocks] == [0, 8]
    assert ST.verify_terminal_trace(trace) is None


def test_mz_terminal_trace_binds_exit_selector_with_a_loaded_status_byte() -> None:
    trace = ST.trace_real16_terminal(mz(bytes.fromhex("b44c a00002 cd21")), dos_environment())
    assert trace.site is not None and trace.site.address == trace.entry + 5
    assert ST.verify_terminal_trace(trace) is None


def test_mz_terminal_trace_allows_a_write_to_an_unfetched_image_byte() -> None:
    trace = ST.trace_real16_terminal(
        mz(bytes.fromhex("2ec6060b0041 b8074ccd21 00")), dos_environment(),
    )
    assert ST.MemoryWriteSite(trace.entry + 11, 1) in trace.real16_write_sites
    assert ST.verify_terminal_trace(trace) is None
    forged = ST.verify_terminal_trace(replace(trace, real16_write_sites=()))
    assert forged is not None and forged.kind is ST.TerminalRefusalKind.STALE_EVIDENCE


def test_mz_terminal_trace_refuses_writes_to_a_later_fetched_instruction() -> None:
    with pytest.raises(ST.TerminalRefusal) as caught:
        ST.trace_real16_terminal(
            mz(bytes.fromhex("2ec606060090 b8074ccd21")), dos_environment(),
        )
    assert caught.value.kind is ST.TerminalRefusalKind.CODE_WRITE


def test_mz_terminal_trace_accepts_a_real16_data_segment_move() -> None:
    trace = ST.trace_real16_terminal(
        mz(bytes.fromhex("b80110 8ed8 b8074ccd21")), dos_environment(),
    )
    assert ST.verify_terminal_trace(trace) is None


def test_mz_terminal_stack_switch_preserves_interrupt_flag_and_frame_address() -> None:
    """The switched stack and the final IF are observable in the DOS frame."""
    stack_switch = bytes.fromhex("b88010 fa 8ed0 bcf008 fb")
    exit_dos = bytes.fromhex("b8074c cd21")
    original = stack_switch + exit_dos
    trace = ST.trace_real16_terminal(mz(original), dos_environment())
    assert ST.verify_terminal_trace(trace) is None

    interrupts_disabled = stack_switch[:-1] + b"\x90" + exit_dos
    different_stack = bytes.fromhex("b89010") + stack_switch[3:] + exit_dos
    for candidate in (interrupts_disabled, different_stack):
        result = compare_mz(original, candidate)
        assert result.status is ST.TerminalComparisonStatus.COUNTEREXAMPLE

    environment = dos_environment()
    registers = tuple((name, 0x0202 if name == "eflags" else value) for name, value in environment.registers)
    enabled = replace(environment, registers=registers)
    without_cli = interrupts_disabled[:3] + b"\x90" + interrupts_disabled[4:]
    result = compare_mz(interrupts_disabled, without_cli, environment=enabled)
    assert result.status is ST.TerminalComparisonStatus.COUNTEREXAMPLE


def test_mz_terminal_symbolic_dosbox_entry_writes_psp_stack_pointer() -> None:
    """The declared DOSBox entry writes a pointer the guest can observe."""
    environment = replace(
        dos_environment(),
        dosbox_int21_entry_policy=DosBoxInt21EntryPolicy8616(0x1000),
        version_policy=VersionPolicy(5, 0, 0xFF, 0),
    )
    query = bytes.fromhex("b80030 cd21")
    read_saved_pointer = query + bytes.fromhex("a12e00 b44c cd21")
    expected_pointer = query + bytes.fromhex("b8e84c 9090 cd21")
    result = compare_mz(read_saved_pointer, expected_pointer, environment=environment)
    assert result.status is ST.TerminalComparisonStatus.EQUIVALENT


@pytest.mark.parametrize("paragraphs", (0x0180, 0x0200, 0x0300))
def test_mz_terminal_dosbox_resize_matches_replay_and_checks_live_chain(paragraphs: int) -> None:
    """A resize receipt binds the actual MCB bytes and all allocator writes."""
    header = b"Z\x00\x10\x00\x02" + bytes(11)
    environment = replace(
        dos_environment(),
        dosbox_int21_entry_policy=DosBoxInt21EntryPolicy8616(0x1000),
        resize_policy=DosboxResizePolicy(0x1000, (DosboxMcbEntry(0x0FFF, header),)),
        extra_memory=(InitialMemoryRegion(SegOffset(0x0FFF, 0), header),),
    )
    negated = (-paragraphs & 0xFFFF).to_bytes(2, "little")
    resize_exit = bytes.fromhex("b8004a bb") + negated + bytes.fromhex("f7db cd21 b8074c cd21")
    trace = ST.trace_real16_terminal(mz(resize_exit), environment)
    assert trace.dosbox_released_arena == (DosboxMcbEntry(0x0FFF, b"Z\0\0\0\x02" + bytes(11)),)
    assert ST.verify_terminal_trace(trace) is None
    forged_arena = ST.verify_terminal_trace(replace(trace, dosbox_released_arena=()))
    assert forged_arena is not None and forged_arena.kind is ST.TerminalRefusalKind.STALE_EVIDENCE
    concrete = replay_program(program_from_mz_bytes(mz(resize_exit), environment))
    expected = next(event for event in concrete.events if event.kind is ProgramEventKind.DOS_RESIZE)
    assert trace.service_events[0].data == expected.data
    forged = replace(trace.service_events[0], data=b"forged")
    refusal = ST.verify_terminal_trace(replace(trace, service_events=(forged,)))
    assert refusal is not None and refusal.kind is ST.TerminalRefusalKind.STALE_EVIDENCE
    corrupt_chain = bytes.fromhex("b8ff0f 8ed8 c606070001")
    with pytest.raises(ST.TerminalRefusal) as caught:
        ST.trace_real16_terminal(mz(corrupt_chain + resize_exit), environment)
    assert caught.value.kind is ST.TerminalRefusalKind.SERVICE_GUARD_UNPROVED


def test_mz_terminal_restores_dosbox_parent_from_bound_snapshot() -> None:
    """Admit the DOS-owned parent frame without mapping upper memory into the guest."""
    base = dos_environment()
    memory = bytearray(base.allocation)
    memory[0x0A:0x18] = bytes.fromhex("c82000f000001801100118011801")
    snapshot = DosboxParentStackSnapshot(
        0x118, bytes.fromhex("e6058ec8"), bytes.fromhex("004bfe0500001e060000000000008ec88ec8"),
    )
    environment = replace(
        base, allocation=bytes(memory), dosbox_int21_entry_policy=DosBoxInt21EntryPolicy8616(0x1000),
        dosbox_parent_stack=snapshot,
    )
    executable = mz(bytes.fromhex("b8074c cd21"))
    trace = ST.trace_real16_terminal(executable, environment)
    parent = trace.dosbox_parent_return
    assert isinstance(parent, DosboxParentReturn)
    assert (parent.parent_psp, parent.ss, parent.sp) == (0x118, 0xC88E, 0x05F8)
    assert parent.frame == bytes.fromhex("c82000f00272")
    assert parent.return_status == b"\x07\x00"
    assert not environment.memory_layout().contains(0xC8EC6, 18)
    assert ST.verify_terminal_trace(trace) is None
    changed = replace(environment, dosbox_parent_stack=replace(snapshot, saved_registers=bytes(18)))
    other = ST.trace_real16_terminal(executable, changed)
    assert other.boot_identity != trace.boot_identity
    assert other.environment_identity != trace.environment_identity
    assert ST.verify_terminal_trace(replace(trace, environment=changed)) is not None
    with pytest.raises(ValueError, match="overlaps guest memory"):
        replace(environment, extra_memory=(InitialMemoryRegion(SegOffset(0x118, 0x2E), snapshot.saved_stack),))


@pytest.mark.parametrize(("direction", "opcode", "count"), ((b"\xfc", b"\xaa", 3), (b"\xfd", b"\xab", 3),
                                                           (b"\xfc", b"\xaa", 24)))
def test_mz_terminal_counted_stos_matches_individual_stores(direction: bytes, opcode: bytes, count: int) -> None:
    """REP and explicit stores agree on their bytes and destination index."""
    setup = bytes.fromhex("b85501 bf0402 b9") + count.to_bytes(2, "little") + direction
    terminate = bytes.fromhex("33c9 b8074c cd21")
    repeated = setup + b"\xf3" + opcode + b"\x90" * (count - 2) + terminate
    explicit = setup + opcode * count + terminate
    assert compare_mz(repeated, explicit).status is ST.TerminalComparisonStatus.EQUIVALENT
    short = setup + opcode * (count - 1) + b"\x90" + terminate
    assert compare_mz(repeated, short).status is ST.TerminalComparisonStatus.COUNTEREXAMPLE


def test_mz_terminal_zero_count_stos_ignores_an_unmapped_destination() -> None:
    """An empty repeat retires without checking or touching destination memory."""
    setup = bytes.fromhex("b80040 8ec0 bf0000 b90000")
    terminate = bytes.fromhex("b8074c cd21")
    result = compare_mz(setup + b"\xf3\xaa" + terminate, setup + b"\x90\x90" + terminate)
    assert result.status is ST.TerminalComparisonStatus.EQUIVALENT


def test_mz_terminal_repeat_store_refuses_an_unbounded_expansion() -> None:
    """Exceeding the exact store budget cannot yield a proof."""
    program = mz(bytes.fromhex("fc bf0002 b98100 f3aa b8074c cd21"))
    with pytest.raises(ST.TerminalRefusal) as caught:
        ST.trace_real16_terminal(program, dos_environment())
    assert caught.value.kind is ST.TerminalRefusalKind.BLOCK_LIMIT


def test_mz_terminal_trace_reads_a_data_segment_from_the_checked_stack() -> None:
    trace = ST.trace_real16_terminal(
        mz(bytes.fromhex("b80110 50 1f b8074ccd21")), dos_environment(),
    )
    assert ST.verify_terminal_trace(trace) is None


def test_mz_terminal_trace_can_load_ds_through_a_code_segment_override() -> None:
    trace = ST.trace_real16_terminal(
        mz(bytes.fromhex("2e8e1e0a00 b8074ccd21 0110")), dos_environment(),
    )
    assert ST.verify_terminal_trace(trace) is None
    assert any(site.address == trace.entry + 10 for site in trace.initial_read_sites)


def test_mz_terminal_trace_can_read_through_a_restored_data_segment() -> None:
    trace = ST.trace_real16_terminal(
        mz(bytes.fromhex("b80110 50 1f a10000 b8074ccd21")), dos_environment(),
    )
    assert ST.verify_terminal_trace(trace) is None
    assert any(site.address == 0x10010 for site in trace.initial_read_sites)


def test_mz_terminal_trace_can_use_a_pointer_assembled_by_byte_stores() -> None:
    trace = ST.trace_real16_terminal(
        mz(bytes.fromhex("c606000500 c606010505 8b1e0005 8b07 b8074ccd21")), dos_environment(),
    )
    assert ST.verify_terminal_trace(trace) is None


@pytest.mark.parametrize(("scan", "data"), ((b"\xf2\xae", b"BA"), (b"\xf3\xae", b"AB")))
def test_mz_terminal_trace_stops_repeated_scasb_when_its_condition_fails(scan: bytes, data: bytes) -> None:
    """Repeat termination consumes ZF even when later instructions overwrite it."""
    environment = dos_environment()
    arena = bytearray(environment.allocation)
    arena[0x300:0x302] = data
    trace = ST.trace_real16_terminal(
        mz(bytes.fromhex("b90300 bf0003 b041 fc") + scan + bytes.fromhex("45 ae b8074ccd21")),
        replace(environment, allocation=bytes(arena)),
    )
    entry = trace.blocks[0].address
    assert [block.address - entry for block in trace.blocks].count(9) == 2
    assert ST.verify_terminal_trace(trace) is None


def test_mz_terminal_trace_scasb_with_zero_cx_does_not_read_unmapped_bytes() -> None:
    trace = ST.trace_real16_terminal(
        mz(bytes.fromhex("b90000 bf00f0 b041 fc f2ae b8074ccd21")),
        dos_environment(),
    )
    assert ST.verify_terminal_trace(trace) is None


def test_mz_terminal_trace_retains_concrete_scan_state_over_many_iterations() -> None:
    trace = ST.trace_real16_terminal(
        mz(bytes.fromhex("06 07 b92000 bf0003 b041 fc f2ae b8074ccd21")),
        dos_environment(),
        limits=ST.TerminalLimits(max_blocks=40, max_instructions=64),
    )
    assert sum(block.guarded for block in trace.blocks) == 32
    assert ST.verify_terminal_trace(trace) is None


def test_mz_terminal_trace_follows_a_proved_conditional_jump() -> None:
    trace = ST.trace_real16_terminal(
        mz(bytes.fromhex("b80100 3d0100 7405 b8034ccd21 b8074ccd21")),
        dos_environment(),
    )
    entry = trace.blocks[0].address
    assert [block.address - entry for block in trace.blocks] == [0, 13]
    assert ST.verify_terminal_trace(trace) is None
    forged = replace(trace, blocks=(replace(trace.blocks[0], guarded=False), trace.blocks[1]))
    refusal = ST.verify_terminal_trace(forged)
    assert refusal is not None and refusal.kind is ST.TerminalRefusalKind.STALE_EVIDENCE


def test_mz_terminal_trace_follows_the_native_counter_loop() -> None:
    trace = ST.trace_real16_terminal(
        mz(bytes.fromhex("b90300 31c0 40 e2fd b44ccd21")), dos_environment(),
    )
    assert [block.address - trace.entry for block in trace.blocks] == [0, 5, 5, 8]
    assert ST.verify_terminal_trace(trace) is None


def test_mz_equivalent_terminations_proved() -> None:
    """Byte-different but semantically identical exits prove EQUIVALENT.

    The candidate appends never-executed trailing bytes: the file and boot
    identities differ while every observable effect — the frame's stored
    return IP included — is identical.
    """
    environment = dos_environment()
    result = ST.compare_symbolic_terminals(
        mz(bytes.fromhex("b8074ccd21")),
        environment,
        mz(bytes.fromhex("b8074ccd21") + b"\x90" * 4),
        environment,
    )
    assert result.status is ST.TerminalComparisonStatus.EQUIVALENT
    assert result.architecture is not None and result.architecture.name == "REAL16"
    assert result.service is ST.TerminalService.DOS_TERMINATE
    assert result.environment_identity
    assert result.oracle.trace is not None and result.candidate.trace is not None
    for trace in (result.oracle.trace, result.candidate.trace):
        assert trace.event_kind.name == "DOS_EXIT"
        assert trace.payload_bits == 8
        assert trace.blocks
        assert trace.counters.raw_fact_count == len(trace.blocks)
        assert trace.counters.materialized_count > 0
        assert trace.counters.failure_count == 0
    assert result.counters.raw_fact_count == len(result.oracle.trace.blocks) + len(
        result.candidate.trace.blocks
    )
    assert result.counters.failure_count == 0


def test_mz_prefix_memory_effects_proved_and_compared() -> None:
    """Identical prefix stores plus the int-entry frame prove equal memory.

    ``ds:0x1200`` resolves to 0x11200 inside the declared arena,
    below the PSP-relative code range.
    """
    code = bytes.fromhex("c606001204b8074ccd21")
    result = compare_mz(code, code)
    assert result.status is ST.TerminalComparisonStatus.EQUIVALENT
    trace = result.oracle.trace
    assert trace is not None and "memory" in trace.document["outputs"]
    assert "terminal_payload" in trace.document["outputs"]


def test_mz_changed_exit_code_counterexample() -> None:
    """AL=7 vs AL=8 yields a solver counterexample on the payload output."""
    result = compare_mz(bytes.fromhex("b8074ccd21"), bytes.fromhex("b8084ccd21"))
    assert result.status is ST.TerminalComparisonStatus.COUNTEREXAMPLE
    assert "terminal_payload" in result.diverged
    assert "ax" in result.diverged


def test_mz_payload_witness_uses_captured_initial_bytes() -> None:
    """One differing payload under admitted boot bytes disproves terminal equivalence."""
    original = bytes.fromhex("a00002 9090 b44c cd21")
    adjusted = bytes.fromhex("a00002 0401 b44c cd21")
    result = compare_mz(original, adjusted)
    assert result.status is ST.TerminalComparisonStatus.COUNTEREXAMPLE
    assert result.diverged == ("terminal_payload",)
    assert result.model["oracle_terminal_payload"] == 3
    assert result.model["candidate_terminal_payload"] == 4


def test_mz_changed_prefix_store_counterexample() -> None:
    """A changed prefix byte store is a memory divergence, not agreement."""
    result = compare_mz(
        bytes.fromhex("c606001204b8074ccd21"),
        bytes.fromhex("c606001205b8074ccd21"),
    )
    assert result.status is ST.TerminalComparisonStatus.COUNTEREXAMPLE
    assert "memory" in result.diverged


def test_mz_declared_initial_read_equivalent() -> None:
    """A readable declared arena load is admitted and compared symbolically."""
    code = bytes.fromhex("a10010b8074ccd21")  # mov ax,[ds:0x1000] — inside arena
    result = compare_mz(code, code)
    assert result.status is ST.TerminalComparisonStatus.EQUIVALENT
    trace = result.oracle.trace
    assert trace is not None
    assert trace.initial_read_sites
    assert all(site.initialized == b"\xa5" * site.size for site in trace.initial_read_sites)


def test_mz_initial_bytes_mismatch_is_premise_mismatch() -> None:
    """A code byte read falsifies shared initial memory across differing boots."""
    result = compare_mz(
        bytes.fromhex("a10001b8074ccd21"),  # mov ax,[ds:0x0100] — first image bytes
        bytes.fromhex("90b8074ccd21"),
    )
    assert result.status is ST.TerminalComparisonStatus.PREMISE_MISMATCH
    assert {
        "kind": "lane_initialized_dos_exit_payloads",
        "oracle_terminal_payload": 7,
        "candidate_terminal_payload": 7,
    } in result.assumptions


def test_mz_image_read_exit_payload_counterexample() -> None:
    """Different loaded image bytes can prove an exit mismatch on the same DOS state."""
    code = bytes.fromhex("a00701 b44c cd21")  # mov al,[ds:0107h]; terminate; image data
    result = compare_mz(code + b"\x07", code + b"\x08")
    assert result.status is ST.TerminalComparisonStatus.COUNTEREXAMPLE, result.detail
    assert result.diverged == ("terminal_payload",)
    assert result.model == {"oracle_terminal_payload": 7, "candidate_terminal_payload": 8}


@pytest.mark.parametrize("candidate_writes_vector", (False, True))
def test_mz_image_read_vector_counterexample_with_equal_exit_payload(candidate_writes_vector: bool) -> None:
    """An image-byte premise mismatch cannot hide a proved persistent vector change."""
    vector = SegOffset(0x54, 0x21)
    ivt = bytearray(0x400)
    ivt[0x84:0x88] = bytes.fromhex("21005400")
    environment = replace(
        dos_environment(), extra_memory=(InitialMemoryRegion(SegOffset(0, 0), bytes(ivt)),),
        vector_policy=VectorPolicy(vector),
    )
    prefix = bytes.fromhex("2ea01100 ba")
    suffix = bytes.fromhex("b80025 cd21 b8074c cd21")
    oracle = prefix + b"\x11\x11" + suffix + b"\x07"
    candidate_suffix = suffix if candidate_writes_vector else bytes.fromhex("9090909090 b8074c cd21")
    candidate = prefix + b"\x22\x22" + candidate_suffix + b"\x08"
    result = compare_mz(oracle, candidate, environment=environment)
    assert result.status is ST.TerminalComparisonStatus.COUNTEREXAMPLE, result.detail
    assert result.diverged == ("ivt:0x00",)
    trace = result.oracle.trace
    assert trace is not None
    forged = ST.verify_terminal_trace(replace(trace, real16_ivt_after_prefix=()))
    assert forged is not None and forged.kind is ST.TerminalRefusalKind.STALE_EVIDENCE


def test_mz_changed_frame_byte_counterexample() -> None:
    """Different declared flags change the stored frame — still compared."""
    oracle_env = dos_environment()
    candidate_env = replace(
        oracle_env,
        registers=tuple(
            (name, 3 if name == "eflags" else value)
            for name, value in oracle_env.registers
        ),
    )
    code = bytes.fromhex("b8074ccd21")
    result = ST.compare_symbolic_terminals(
        mz(code), oracle_env, mz(code), candidate_env
    )
    # Environment identities differ, so premise mismatch precedes solving.
    assert result.status is ST.TerminalComparisonStatus.PREMISE_MISMATCH


# ---------------------------------------------------------------------------
# Real16 typed refusals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(  # type: ignore[untyped-decorator]
    "code,kinds",
    [
        ("c3", (ST.TerminalRefusalKind.RETURN_NOT_TERMINAL,)),        # ret near
        ("ebfe", (ST.TerminalRefusalKind.LOOP_BOUNDARY,
                  ST.TerminalRefusalKind.INDIRECT_CONTROL)),         # jmp self
        ("e480", (ST.TerminalRefusalKind.ENVIRONMENT_EFFECT,)),       # in al,0x80
        ("b409cd21", (ST.TerminalRefusalKind.UNDECLARED_SERVICE,)),   # ah=09h
        ("b8074ccd20", (ST.TerminalRefusalKind.UNDECLARED_SERVICE,)), # int 20h
        ("58cd21", (ST.TerminalRefusalKind.UNDECLARED_SERVICE,)),    # pop ax; declared stack bytes
        ("e80000", (ST.TerminalRefusalKind.CONTROL_ESCAPE,)),        # call outside image
        ("ffd0", (ST.TerminalRefusalKind.CALL_BOUNDARY,)),          # indirect call ax
        ("b800408ed0b8074ccd21", (ST.TerminalRefusalKind.INTERRUPT_FRAME,)),  # frame beyond the arena
        ("b801105017b8074ccd21", (ST.TerminalRefusalKind.INSTRUCTION_SCOPE,)),  # pop ss
        ("b8ffff501fa10000b8074ccd21", (ST.TerminalRefusalKind.UNDECLARED_READ,)),
        ("cd10", (ST.TerminalRefusalKind.UNDECLARED_SERVICE,)),       # int 10h BIOS video
        ("c606000104b8074ccd21", (ST.TerminalRefusalKind.CODE_WRITE,)),
        ("c606005000b8074ccd21", (ST.TerminalRefusalKind.UNDECLARED_WRITE,)),
        ("a10020b8074ccd21", (ST.TerminalRefusalKind.UNDECLARED_READ,)),     # ds:0x2000 = arena end
        ("a1ff1fb8074ccd21", (ST.TerminalRefusalKind.UNDECLARED_READ,)),     # word read crosses arena end
        ("a1002031c0b8074ccd21", (ST.TerminalRefusalKind.UNDECLARED_READ,)), # discarded read still faults
        ("a1001089c38b07b8074ccd21", (ST.TerminalRefusalKind.UNDECLARED_READ,)),
        ("0f31", (ST.TerminalRefusalKind.LIFT,
                  ST.TerminalRefusalKind.ENVIRONMENT_EFFECT)),       # rdtsc: lift or machine state
    ],
)
def test_mz_refusals_are_typed(code: str, kinds: tuple[ST.TerminalRefusalKind, ...]) -> None:
    """Each boundary outside the slice is a typed refusal with its kind."""
    try:
        ST.trace_real16_terminal(mz(bytes.fromhex(code)), dos_environment())
    except ST.TerminalRefusal as refusal:
        assert refusal.kind in kinds, f"{code}: got {refusal.kind.value}: {refusal.detail}"
        return
    raise AssertionError(f"{code} must refuse, got an admitted trace")


def test_mz_refusal_propagates_through_compare() -> None:
    """A refused lane produces REFUSED with the typed reason, not UNKNOWN."""
    result = compare_mz(bytes.fromhex("b8074ccd21"), bytes.fromhex("c3"))
    assert result.status is ST.TerminalComparisonStatus.REFUSED
    assert "return_not_terminal" in result.detail
    assert result.counters.failure_count == 1


def test_mz_environment_identity_mismatch() -> None:
    """Different declared environments refuse a shared verdict."""
    oracle_env = dos_environment()
    arena = bytearray(oracle_env.allocation)
    arena[0x200] = 4
    candidate_env = replace(oracle_env, allocation=bytes(arena))
    code = bytes.fromhex("b8074ccd21")
    result = ST.compare_symbolic_terminals(mz(code), oracle_env, mz(code), candidate_env)
    assert result.status is ST.TerminalComparisonStatus.PREMISE_MISMATCH
    assert result.assumptions


def test_mz_stale_block_bytes_refuse_verification() -> None:
    """A trace bound to mutated retained bytes fails re-verification."""
    trace = ST.trace_real16_terminal(mz(bytes.fromhex("b8074ccd21")), dos_environment())
    stale = replace(trace, source=mz(bytes.fromhex("b8084ccd21")))
    refusal = ST.verify_terminal_trace(stale)
    assert refusal is not None
    assert refusal.kind is ST.TerminalRefusalKind.STALE_EVIDENCE
    assert ST.verify_terminal_trace(trace) is None


# ---------------------------------------------------------------------------
# Flat32 PE declared-gateway positives and refusals
# ---------------------------------------------------------------------------


def test_pe_equivalent_terminations_proved() -> None:
    """Identical exit code plus never-executed trailing bytes prove EQUIVALENT.

    The pushed return address is observable memory state, so a shifted call
    site would genuinely diverge; equivalence is only honest when the
    executed bytes are identical.
    """
    result = ST.compare_symbolic_terminals(
        pe32_bytes(exit_code()), pe_environment(),
        pe32_bytes(exit_code() + b"\x90" * 4), pe_environment(),
    )
    assert result.status is ST.TerminalComparisonStatus.EQUIVALENT
    trace = result.oracle.trace
    assert trace is not None
    assert trace.service is ST.TerminalService.PE_DECLARED_EXIT
    assert trace.payload_bits == 32
    assert trace.event_kind.name == "PE_EXIT"
    assert result.environment_identity
    assert any(
        premise.get("kind") == "scope_limitation" and "not Windows import" in premise["detail"]
        for premise in result.assumptions
    )


def test_pe_walk_uses_explicit_architecture_without_global_installation(monkeypatch) -> None:
    """Observe the real walker while engine register globals retain their owners."""
    original_map = ST.S.REG_BY_OFFSET
    original_reader = ST.S._read_register
    original_statement = ST.S._lower_irsb_statement
    calls = []

    def checked_statement(statement, state, **kwargs):
        assert ST.S.REG_BY_OFFSET is original_map
        assert ST.S._read_register is original_reader
        assert state.architecture is not None
        assert state.architecture.control_register == "eip"
        calls.append(statement.tag)
        return original_statement(statement, state, **kwargs)

    monkeypatch.setattr(ST.S, "_lower_irsb_statement", checked_statement)
    trace = ST.trace_flat32_terminal(pe32_bytes(exit_code()), pe_environment())
    assert trace.service is ST.TerminalService.PE_DECLARED_EXIT
    assert calls
    assert ST.S.REG_BY_OFFSET is original_map


def test_pe_jmp_gateway_boundary() -> None:
    """A direct long jump to the declared gateway is the same boundary kind."""
    code = b"\x68" + struct.pack("<I", 0x42) + b"\xe9" + struct.pack(
        "<i", EXIT - (ENTRY + 5 + 5)
    )
    result = compare_pe(code, code)
    assert result.status is ST.TerminalComparisonStatus.EQUIVALENT
    assert result.oracle.trace is not None
    assert result.oracle.trace.site.encoding == b"\xe9" + struct.pack(
        "<i", EXIT - (ENTRY + 10)
    )


def test_pe_changed_exit_payload_counterexample() -> None:
    """A changed pushed dword diverges on terminal_payload."""
    result = compare_pe(exit_code(), exit_code(0x12345679))
    assert result.status is ST.TerminalComparisonStatus.COUNTEREXAMPLE
    assert "terminal_payload" in result.diverged


def test_pe_changed_prefix_memory_counterexample() -> None:
    """A changed declared-memory byte store diverges on the memory output."""
    oracle = exit_code(prefix=b"\xc6\x05" + struct.pack("<I", STACK + 16) + b"\x42")
    candidate = exit_code(prefix=b"\xc6\x05" + struct.pack("<I", STACK + 16) + b"\x43")
    result = compare_pe(oracle, candidate)
    assert result.status is ST.TerminalComparisonStatus.COUNTEREXAMPLE
    assert "memory" in result.diverged


def test_pe_changed_gateway_target_refused() -> None:
    """A call aimed beside the declared gateway is undeclared, not terminal."""
    code = b"\x68" + struct.pack("<I", 7) + b"\xe8" + struct.pack(
        "<i", (EXIT + 4) - (ENTRY + 10)
    )
    with pytest.raises(ST.TerminalRefusal) as error:
        ST.trace_flat32_terminal(pe32_bytes(code), pe_environment())
    assert error.value.kind is ST.TerminalRefusalKind.UNDECLARED_SERVICE


@pytest.mark.parametrize(  # type: ignore[untyped-decorator]
    "code,kinds",
    [
        (b"\xc3", (ST.TerminalRefusalKind.RETURN_NOT_TERMINAL,)),
        (b"\xeb\xfe", (ST.TerminalRefusalKind.LOOP_BOUNDARY,)),
        (b"\xe4\x80", (ST.TerminalRefusalKind.ENVIRONMENT_EFFECT,)),
        (b"\xf4", (ST.TerminalRefusalKind.INSTRUCTION_SCOPE,)),        # hlt = privileged
        (b"\x8e\xd8", (ST.TerminalRefusalKind.INSTRUCTION_SCOPE,)),    # mov ds,ax
        (b"\xff\x10", (                                              # call [eax]: read at 0 faults
            ST.TerminalRefusalKind.UNDECLARED_READ,
            ST.TerminalRefusalKind.INDIRECT_CONTROL,
        )),
        # xor ebx,ebx; div ebx is no longer a refusal: a proved #DE is an
        # admitted processor-fault outcome — see test_symbolic_terminal_faults.
        (exit_code(prefix=b"\xc6\x05" + struct.pack("<I", ENTRY + 8) + b"\x00"), (
            ST.TerminalRefusalKind.CODE_WRITE,                         # store onto a code byte
        )),
        (exit_code(prefix=b"\xa1\x00\x00\x00\x00"), (
            ST.TerminalRefusalKind.UNDECLARED_READ,                    # mov eax,[0] — unmapped
        )),
        (exit_code(prefix=b"\xa1\x00\x00\x00\x00\x31\xc0"), (
            ST.TerminalRefusalKind.UNDECLARED_READ,                    # discarded read still faults
        )),
        (exit_code(prefix=b"\xa1\xfe\x1f\x00\x10"), (
            ST.TerminalRefusalKind.UNDECLARED_READ,                    # dword read crosses env top
        )),
        (exit_code(prefix=b"\xa1\x00\x10\x00\x10\x8b\x00"), (
            ST.TerminalRefusalKind.UNDECLARED_READ,                   # mov eax,[eax] — concrete outside image
        )),
    ],
)
def test_pe_refusals_are_typed(code: bytes, kinds: tuple[ST.TerminalRefusalKind, ...]) -> None:
    """Every non-gateway outcome is a typed refusal on the flat32 lane."""
    try:
        ST.trace_flat32_terminal(pe32_bytes(code), pe_environment())
    except ST.TerminalRefusal as refusal:
        assert refusal.kind in kinds, f"{code.hex()}: got {refusal.kind.value}: {refusal.detail}"
        return
    raise AssertionError(f"{code.hex()} must refuse, got an admitted trace")


def test_pe_declared_read_equivalent() -> None:
    """A declared readable dword load is admitted and compared symbolically."""
    code = exit_code(prefix=b"\xa1" + struct.pack("<I", STACK))
    result = compare_pe(code, code)
    assert result.status is ST.TerminalComparisonStatus.EQUIVALENT


def test_pe_initial_bytes_mismatch_is_premise_mismatch() -> None:
    """A code byte read falsifies shared initial memory across differing boots."""
    result = compare_pe(
        exit_code(prefix=b"\xa1" + struct.pack("<I", ENTRY)),
        exit_code(prefix=b"\x90" * 5),
    )
    assert result.status is ST.TerminalComparisonStatus.PREMISE_MISMATCH


def test_pe_environment_mismatch() -> None:
    """Changed declared registers change the environment identity."""
    oracle_env = pe_environment()
    candidate_env = replace(
        oracle_env,
        registers=tuple(
            (name, 1 if name == "ebx" else value) for name, value in oracle_env.registers
        ),
    )
    code = exit_code()
    result = ST.compare_symbolic_terminals(
        pe32_bytes(code), oracle_env, pe32_bytes(code), candidate_env
    )
    assert result.status is ST.TerminalComparisonStatus.PREMISE_MISMATCH


# ---------------------------------------------------------------------------
# Premise propagation, concrete separation and counters
# ---------------------------------------------------------------------------


def test_premise_propagation_into_environment_model() -> None:
    """The service premise is visible through the shared proof-domain view."""
    result = compare_mz(bytes.fromhex("b8074ccd21"), bytes.fromhex("b8074ccd21"))
    assert result.status is ST.TerminalComparisonStatus.EQUIVALENT
    model = result.environment_model()
    assert model.external_effects is OutcomeAdmission.COMPARED
    # A service-boundary equivalence did not exercise the fault domain:
    # supported faults are now compared, never blanket-refused, and only a
    # compared processor-fault verdict projects COMPARED.
    assert model.faults is OutcomeAdmission.NOT_ESTABLISHED
    kinds = {premise.get("kind") for premise in model.premise}
    assert "declared_environment_identity" in kinds
    assert "terminal_service_contract" in kinds
    assert "joint_premise" in kinds
    refused = compare_mz(bytes.fromhex("c3"), bytes.fromhex("c3"))
    assert refused.environment_model().external_effects is OutcomeAdmission.NOT_ESTABLISHED


def test_symbolic_verdict_is_distinct_from_concrete_replay() -> None:
    """Concrete receipts and symbolic verdicts are different typed layers."""
    from tools.dosunit.runtime.real16_program_boot import program_from_mz_bytes

    code = mz(bytes.fromhex("b8074ccd21"))
    env = dos_environment()
    concrete = replay_program(program_from_mz_bytes(code, env))
    symbolic = ST.compare_symbolic_terminals(code, env, code, env)
    assert concrete.status is ProgramStatus.TERMINATED
    assert symbolic.status is ST.TerminalComparisonStatus.EQUIVALENT
    assert isinstance(symbolic.status, ST.TerminalComparisonStatus)
    assert not isinstance(symbolic.status, ProgramAgreement)
    assert concrete.exit_code == 7
    assert compare_programs(concrete, concrete) is ProgramAgreement.AGREED


def test_fact_counters_close_on_every_path() -> None:
    """classified facts always materialize or the counter pipeline stays closed."""
    for result in (
        compare_mz(bytes.fromhex("b8074ccd21"), bytes.fromhex("b8074ccd21")),
        compare_mz(bytes.fromhex("b8074ccd21"), bytes.fromhex("b8084ccd21")),
        compare_mz(bytes.fromhex("c3"), bytes.fromhex("b8074ccd21")),
        compare_pe(exit_code(), exit_code(0x12345679)),
    ):
        counters = result.counters
        assert counters.raw_fact_count >= counters.normalized_fact_count >= 0
        if result.status is ST.TerminalComparisonStatus.EQUIVALENT:
            assert counters.materialized_count > 0
            assert counters.failure_count == 0
        if result.status is ST.TerminalComparisonStatus.REFUSED:
            assert counters.failure_count >= 1
