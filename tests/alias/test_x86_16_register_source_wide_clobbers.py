"""Do not reuse narrow register sources across overlapping 80386 writes."""

from types import SimpleNamespace

import pytest
from capstone import CS_ARCH_X86, CS_MODE_16, Cs

from inertia.alias.register_reaching_source import RegisterReachingSourceVerdict8616
from inertia.cli.project_loading import _build_project_from_bytes
from inertia.semantics.callsite_register_instruction_facts import instruction_writes_register_8616
from inertia.semantics.callsite_register_provenance import recover_register_source_before_instruction_8616
from inertia.semantics.register_value_preservation import (
    ByteReturnExtensionKind8616,
    decoded_byte_return_extension_8616,
    decoded_instruction_leaves_register_untouched_8616,
    decoded_instruction_self_clears_register_8616,
    decoded_register_bit_effects_8616,
    register_value_family_8616,
    register_value_projection_8616,
)


def decode(code):
    decoder = Cs(CS_ARCH_X86, CS_MODE_16)
    decoder.detail = True
    instruction = next(decoder.disasm(bytes.fromhex(code), 0x1000))
    return SimpleNamespace(insn=instruction, mnemonic=instruction.mnemonic, address=instruction.address)


@pytest.mark.parametrize("code,register", [
    ("66 b8 10 32 54 76", "ax"),
    ("66 b8 10 32 54 76", "ah"),
    ("b0 12", "eax"),
    ("66 be 10 32 54 76", "si"),
    ("be 10 32", "esi"),
    ("66 bd 10 32 54 76", "bp"),
])
def test_decoded_write_overlaps_both_narrow_and_wide_views(code, register):
    assert instruction_writes_register_8616(decode(code), register)


@pytest.mark.parametrize("code,register,effects", [
    ("30 c0", "ax", (0, 0xFF)),
    ("30 e4", "ax", (0, 0xFF00)),
    ("31 c0", "eax", (0, 0xFFFF)),
    ("66 31 c0", "eax", (0, 0xFFFFFFFF)),
    ("89 c3", "ax", (0xFFFF, 0)),
    ("b0 01", "ah", (0, 0)),
])
def test_register_bit_effects_distinguish_inputs_and_partial_kills(code, register, effects):
    assert decoded_register_bit_effects_8616(decode(code), register) == effects


def test_sibling_byte_write_is_not_a_clobber():
    assert not instruction_writes_register_8616(decode("b0 01"), "ah")
    assert decoded_register_bit_effects_8616(object(), "ax") is None


def test_family_overlap_does_not_prove_full_width_clear():
    assert "eax" in register_value_family_8616("ax")
    assert "ax" in register_value_family_8616("eax")
    assert not decoded_instruction_self_clears_register_8616(decode("31 c0"), "eax")
    assert not decoded_instruction_self_clears_register_8616(decode("30 c0"), "ah")


@pytest.mark.parametrize("code", [
    "8d 7e ec",  # lea di,[bp-20]: an address computation
    "83 c4 0a",  # add sp,10
    "57",        # push di
    "bf d8 01",  # mov di,0x1d8
    "fc",        # cld
    "89 0f",     # mov word [bx],cx
    "31 db",     # xor bx,bx reads no incoming value
])
def test_decoded_instruction_leaves_the_return_carrier_untouched(code):
    """An instruction whose decoded register effects name no AX bit leaves AX alone."""
    assert decoded_instruction_leaves_register_untouched_8616(decode(code), "ax")


@pytest.mark.parametrize("code", [
    "8b f0",        # mov si,ax reads the carrier
    "8d 46 fe",     # lea ax,[bp-2] writes it
    "f7 e3",        # mul bx reads and writes it implicitly
    "d7",           # xlat: the decoder reports no accumulator access
    "d4 0a",        # aam
    "27",           # daa
    "6c",           # insb
    "6e",           # outsb
    "cd 21",        # int 21h continues into undecoded code
    "f4",           # hlt
    "e8 33 ff",     # a nested call
])
def test_decoded_instruction_touching_or_leaving_the_carrier_is_not_untouched(code):
    """A read, a write, an unreported accumulator effect or an unseen continuation refuses."""
    assert not decoded_instruction_leaves_register_untouched_8616(decode(code), "ax")


def test_untouched_is_decided_for_the_requested_register_view():
    assert not decoded_instruction_leaves_register_untouched_8616(decode("8d 7e ec"), "di")
    assert decoded_instruction_leaves_register_untouched_8616(decode("8a 07"), "ah")
    assert not decoded_instruction_leaves_register_untouched_8616(decode("8a 07"), "ax")


def test_untouched_refuses_without_decoded_register_detail():
    double = SimpleNamespace(mnemonic="lea", insn=SimpleNamespace(operands=(), reg_name=lambda _reg: ""))
    assert not decoded_instruction_leaves_register_untouched_8616(double, "ax")
    assert not decoded_instruction_leaves_register_untouched_8616(object(), "ax")
    assert decoded_instruction_self_clears_register_8616(decode("66 31 c0"), "ax")
    assert decoded_instruction_self_clears_register_8616(decode("66 31 c0"), "ah")


@pytest.mark.parametrize("writer,reader,projection", [
    ("eax", "ax", (0, 16)),
    ("eax", "ah", (8, 8)),
    ("ax", "al", (0, 8)),
    ("esi", "si", (0, 16)),
    ("ax", "eax", None),
    ("al", "ah", None),
    ("esi", "ax", None),
    ("unknown", "ax", None),
])
def test_register_projection_requires_complete_bit_coverage(writer, reader, projection):
    assert register_value_projection_8616(writer, reader) == projection


def test_narrow_write_does_not_keep_an_old_full_register_constant():
    project = _build_project_from_bytes(
        bytes.fromhex("66 b8 78 56 34 12 b0 10 66 50 c3"),
        base_addr=0x1000, entry_point=0x1000,
    )
    cfg = project.analyses.CFGFast(normalize=True, force_complete_scan=False)
    result = recover_register_source_before_instruction_8616(
        cfg.kb.functions[0x1000], instruction_addr=0x1008, register="eax",
    )
    assert result.verdict is RegisterReachingSourceVerdict8616.UNKNOWN_REFUSE
    assert result.source is None
    assert result.failure_count == 1


@pytest.mark.parametrize("code,register", [
    ("b8 34 12 66 b8 10 32 54 76 50 c3", "ax"),
    ("be 34 12 66 be 10 32 54 76 56 c3", "si"),
])
def test_reaching_source_replaces_stale_word_after_dword_replacement(code, register):
    project = _build_project_from_bytes(bytes.fromhex(code), base_addr=0x1000, entry_point=0x1000)
    cfg = project.analyses.CFGFast(normalize=True, force_complete_scan=False)
    result = recover_register_source_before_instruction_8616(
        cfg.kb.functions[0x1000], instruction_addr=0x1009, register=register,
    )
    assert result.verdict is RegisterReachingSourceVerdict8616.PROVEN
    assert result.source == ("imm", 0x3210)
    assert result.classified_fact_count == result.materialized_count == 1
    assert result.failure_count == 0


@pytest.mark.parametrize("code,accumulator,data,promotes_byte", [
    ("98", (0xFF, 0xFFFF), (0, 0), True),
    ("67 98", (0xFF, 0xFFFF), (0, 0), True),
    ("66 98", (0xFFFF, 0xFFFFFFFF), (0, 0), False),
    ("99", (0xFFFF, 0), (0, 0xFFFF), False),
    ("66 99", (0xFFFFFFFF, 0), (0, 0xFFFFFFFF), False),
])
def test_implicit_sign_extension_masks_follow_operand_size(code, accumulator, data, promotes_byte):
    wrapped = decode(code)
    for instruction in (wrapped, wrapped.insn):
        assert decoded_register_bit_effects_8616(instruction, "eax") == accumulator
        assert decoded_register_bit_effects_8616(instruction, "edx") == data
        expected = ByteReturnExtensionKind8616.SIGN_EXTEND_AL_TO_AX if promotes_byte else None
        assert decoded_byte_return_extension_8616(instruction) is expected


def test_sign_extension_reads_the_source_and_defines_the_whole_result():
    assert decoded_register_bit_effects_8616(decode("98"), "al") == (0xFF, 0xFF)
    assert decoded_register_bit_effects_8616(decode("98"), "ah") == (0, 0xFF)
    assert decoded_register_bit_effects_8616(decode("99"), "ax") == (0xFFFF, 0)
    assert decoded_register_bit_effects_8616(decode("66 98"), "ax") == (0xFFFF, 0xFFFF)


def test_sign_extension_without_operand_size_is_unproved():
    instruction = decode("98")
    decoded = instruction.insn
    instruction.insn = SimpleNamespace(
        id=decoded.id, operands=(), prefix=(), reg_name=decoded.reg_name, regs_access=decoded.regs_access,
    )
    assert decoded_register_bit_effects_8616(instruction, "ax") is None
    assert decoded_byte_return_extension_8616(instruction) is None
