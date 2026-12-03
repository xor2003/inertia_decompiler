"""Decoded complements preserve argument-value provenance and push accounting."""

from types import SimpleNamespace

import pytest
from capstone import CS_ARCH_X86, CS_MODE_16, Cs

import inertia.semantics.callsite_summary as summaries
from inertia.lowering.analysis_helpers import CallTargetSeed


def _instructions(code):
    decoder = Cs(CS_ARCH_X86, CS_MODE_16)
    decoder.detail = True
    return tuple(decoder.disasm(bytes.fromhex(code), 0x1000))


@pytest.mark.parametrize(("code", "register", "mask"), [
    ("b8 34 12 f7 d0 50", "ax", 0xffff),
    ("66 b8 34 12 00 00 66 f7 d0 66 50", "eax", 0xffffffff),
])
def test_register_complement_source(code, register, mask):
    instructions = _instructions(code)
    assert summaries._register_source_from_context_8616(instructions, len(instructions) - 1, register) == (
        "expr", ("imm", 0x1234), (("xor", mask),),
    )


def test_complement_does_not_hide_earlier_push(monkeypatch):
    instructions = _instructions("6a 01 b8 34 12 f7 d0 50 e8 00 00 83 c4 04")
    call = instructions[-2]
    block = SimpleNamespace(capstone=SimpleNamespace(insns=instructions))
    function = SimpleNamespace(project=SimpleNamespace(
        arch=SimpleNamespace(name="86_16"), factory=SimpleNamespace(block=lambda *args, **kwargs: block),
    ))
    monkeypatch.setattr(summaries, "collect_neighbor_call_targets", lambda function: [
        CallTargetSeed(call.address, 0x2000, call.address + call.size, "direct_near"),
    ])
    summary = summaries.summarize_x86_16_callsite(function, call.address)
    assert summary.arg_count == 2
    assert summary.push_arg_sources == (
        ("imm", 1), ("expr", ("imm", 0x1234), (("xor", 0xffff),)),
    )


@pytest.mark.parametrize("code", ["f7 d4", "f7 d5", "f7 16 00 20"])
def test_stack_frame_or_memory_complement_is_not_transparent(code):
    assert not summaries._transparent_between_push_args_8616(_instructions(code)[0])


def _definition_behind(skips, register):
    """``mov <register>, 0x1234``, ``skips`` unrelated instructions, ``push <register>``."""
    instructions = _instructions({"cx": "b9", "ax": "b8"}[register] + " 34 12" + " 90" * skips + {"cx": "51", "ax": "50"}[register])
    return instructions, len(instructions) - 1


@pytest.mark.parametrize(("skips", "expected"), [(7, ("imm", 0x1234)), (8, None)])
def test_register_source_scan_stops_after_eight_unrelated_instructions(skips, expected):
    instructions, push_idx = _definition_behind(skips, "cx")
    assert summaries._register_source_from_context_8616(instructions, push_idx, "cx") == expected


@pytest.mark.parametrize(("skips", "expected"), [(5, ("imm", 0x1234)), (6, None)])
def test_pushed_register_scan_stops_after_six_unrelated_instructions(skips, expected):
    """The pushed-register scan owns a tighter limit than its register-source base."""
    instructions, push_idx = _definition_behind(skips, "cx")
    function = SimpleNamespace(project=None)
    assert summaries._local_push_arg_source_8616(function, instructions, push_idx) == expected


def _three_argument_callsite(code, monkeypatch):
    """Summarize ``code`` ending in ``call; add sp, 6`` with one fixed direct target."""
    instructions = _instructions(code)
    call = instructions[-2]
    block = SimpleNamespace(capstone=SimpleNamespace(insns=instructions))
    function = SimpleNamespace(project=SimpleNamespace(
        arch=SimpleNamespace(name="86_16"), factory=SimpleNamespace(block=lambda *args, **kwargs: block),
    ))
    monkeypatch.setattr(summaries, "collect_neighbor_call_targets", lambda function: [
        CallTargetSeed(call.address, 0x2000, call.address + call.size, "direct_near"),
    ])
    return summaries.summarize_x86_16_callsite(function, call.address)


@pytest.mark.parametrize(("value_setup", "count", "low_byte", "value"), [
    ("b8 08 00", "8", "03", "3"),  # mov ax, 8
    ("33 c0", "0", "09", "9"),  # xor ax, ax
    ("b8 34 12", "0x1234", "03", "0x1203"),  # a non-zero high byte survives the low-byte write
])
def test_low_byte_write_after_a_word_push_composes_with_the_word_immediate(
    monkeypatch, value_setup, count, low_byte, value
):
    """``mov ax, N; push ax; mov al, v; push ax`` pushes N, then N's high byte joined with v."""
    summary = _three_argument_callsite(
        value_setup + " 50 b0 " + low_byte + " 50 8d 46 f8 50 e8 00 00 83 c4 06", monkeypatch
    )

    assert summary.arg_count == 3
    assert summary.push_arg_sources == (
        ("imm", int(count, 16)), ("imm", int(value, 16)), ("bp_addr", -8),
    )


def test_low_byte_frame_load_after_a_zero_high_word_push_is_the_zero_extended_byte(monkeypatch):
    summary = _three_argument_callsite("b8 08 00 50 8a 46 fa 50 e8 00 00 83 c4 04", monkeypatch)

    assert summary.push_arg_sources == (("imm", 8), ("expr", ("bp", -6, 1), (("and", 0xFF),)))


def test_low_byte_write_over_an_unproven_word_refuses_the_pushed_value(monkeypatch):
    """The word comes from memory, so its high byte is unknown: no value is proven."""
    instructions = _instructions("8b 46 f8 50 b0 03 50")
    function = SimpleNamespace(project=None)

    assert summaries._local_push_arg_source_8616(function, instructions, len(instructions) - 1) is None
