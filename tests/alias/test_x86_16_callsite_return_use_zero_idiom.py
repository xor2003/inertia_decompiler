from types import SimpleNamespace

import pytest
from capstone import CS_ARCH_X86, CS_MODE_16, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_REG

from inertia.semantics.callsite_summary import (
    CallerReturnUseVerdict8616,
    CallsiteReturnUseKind8616,
    _linear_return_use_after_call_8616,
    _return_use_after_call,
)
from inertia.semantics.register_value_preservation import (
    AxValueView8616,
    ByteReturnExtensionKind8616,
    decoded_byte_return_extension_8616,
    decoded_instruction_self_clears_register_8616,
)


class _Operand:
    def __init__(self, operand_type: int, *, reg: int = 0, imm: int = 0) -> None:
        self.type = operand_type
        self.reg = reg
        self.imm = imm


class _Instruction:
    def __init__(
        self,
        address: int,
        mnemonic: str,
        operands: tuple[_Operand, ...] = (),
        *,
        reg_names: dict[int, str] | None = None,
        size: int = 1,
    ) -> None:
        self.address = address
        self.mnemonic = mnemonic
        self.size = size
        self.insn = SimpleNamespace(
            operands=operands,
            reg_name=lambda reg: (reg_names or {}).get(reg, ""),
        )


@pytest.mark.parametrize("mnemonic", ("sub", "xor"))
def test_exact_same_register_zero_idiom_self_clears_ax(mnemonic: str) -> None:
    instruction = _Instruction(
        0x1000,
        mnemonic,
        (_Operand(X86_OP_REG, reg=2), _Operand(X86_OP_REG, reg=2)),
        reg_names={2: "ax"},
    )

    assert decoded_instruction_self_clears_register_8616(instruction, "ax") is True


def test_different_register_subtraction_does_not_self_clear_ax() -> None:
    instruction = _Instruction(
        0x1000,
        "sub",
        (_Operand(X86_OP_REG, reg=2), _Operand(X86_OP_REG, reg=3)),
        reg_names={2: "ax", 3: "dx"},
    )

    assert decoded_instruction_self_clears_register_8616(instruction, "ax") is False


@pytest.mark.parametrize("written,queried,expected", [
    ("al", "ax", False), ("ah", "ax", False),
    ("al", "ah", False), ("ah", "al", False),
    ("ax", "al", True), ("ax", "ah", True),
])
@pytest.mark.parametrize("mnemonic", ("sub", "xor"))
def test_self_clear_requires_coverage_of_queried_register(written, queried, expected, mnemonic):
    instruction = _Instruction(
        0x1000, mnemonic,
        (_Operand(X86_OP_REG, reg=2), _Operand(X86_OP_REG, reg=2)),
        reg_names={2: written},
    )
    assert decoded_instruction_self_clears_register_8616(instruction, queried) is expected


def test_direct_capstone_sign_extension_under_the_decoder_spelling() -> None:
    """Capstone prints the 16-bit `98` as `cwde`; the census must still name it a sign extension."""
    disassembler = Cs(CS_ARCH_X86, CS_MODE_16)
    disassembler.detail = True
    instruction = next(iter(disassembler.disasm(bytes.fromhex("98"), 0x1000)))

    assert instruction.mnemonic in {"cbw", "cwde"}
    assert decoded_byte_return_extension_8616(
        instruction
    ) is ByteReturnExtensionKind8616.SIGN_EXTEND_AL_TO_AX


def test_census_scan_retains_a_sign_extension_under_the_decoder_spelling() -> None:
    """The fact of a reader behind a decoded `cbw` carries the sign extension and names the reader."""
    insns = _decoded_window("e8 33 ff 98 8b f0 c3")  # call; cbw; mov si,ax; ret
    assert insns[1].mnemonic in {"cbw", "cwde"}

    fact = _linear_return_use_after_call_8616(insns, 0, 0x1000, 0x1000)

    assert (fact.verdict, fact.kind, fact.witness_instruction_addr) == (
        CallerReturnUseVerdict8616.USED, CallsiteReturnUseKind8616.VALUE, 0x1004,
    )
    assert fact.byte_extension is ByteReturnExtensionKind8616.SIGN_EXTEND_AL_TO_AX
    assert fact.byte_extension_instruction_addr == 0x1003


def test_direct_capstone_high_byte_clear_is_zero_extension() -> None:
    disassembler = Cs(CS_ARCH_X86, CS_MODE_16)
    disassembler.detail = True
    instruction = next(iter(disassembler.disasm(bytes.fromhex("2ae4"), 0x1000)))

    assert decoded_instruction_self_clears_register_8616(instruction, "ah") is True
    assert (
        decoded_byte_return_extension_8616(instruction)
        is ByteReturnExtensionKind8616.ZERO_EXTEND_AL_TO_AX
    )


def test_partial_low_byte_clear_does_not_discard_full_return_value():
    instructions = (
        _Instruction(0x1000, "call", size=3),
        _Instruction(0x1003, "xor", (_Operand(X86_OP_REG, reg=2), _Operand(X86_OP_REG, reg=2)),
                     reg_names={2: "al"}, size=2),
        _Instruction(0x1005, "push", (_Operand(X86_OP_REG, reg=3),), reg_names={3: "ax"}),
    )
    register, used, kind = _return_use_after_call(SimpleNamespace(), instructions, 0, 0x1000)
    assert register == "ax"
    assert used is True
    assert kind is CallsiteReturnUseKind8616.VALUE


def test_post_call_sub_ax_ax_is_clobber_not_return_value_use() -> None:
    reg_names = {1: "sp", 2: "ax"}
    instructions = (
        _Instruction(0x1000, "call", size=5),
        _Instruction(
            0x1005,
            "add",
            (_Operand(X86_OP_REG, reg=1), _Operand(X86_OP_IMM, imm=0x10)),
            reg_names=reg_names,
            size=3,
        ),
        _Instruction(
            0x1008,
            "sub",
            (_Operand(X86_OP_REG, reg=2), _Operand(X86_OP_REG, reg=2)),
            reg_names=reg_names,
            size=2,
        ),
        _Instruction(
            0x100A,
            "push",
            (_Operand(X86_OP_REG, reg=2),),
            reg_names=reg_names,
        ),
    )

    return_register, return_used, return_use_kind = _return_use_after_call(
        SimpleNamespace(),
        instructions,
        0,
        0x1000,
    )

    assert return_register == "ax"
    assert return_used is False
    assert return_use_kind is CallsiteReturnUseKind8616.CLOBBERED


def _decoded_window(code: str, address: int = 0x1000) -> tuple[SimpleNamespace, ...]:
    """Decode one call and its successors as the pipeline's instruction wrappers."""
    decoder = Cs(CS_ARCH_X86, CS_MODE_16)
    decoder.detail = True
    return tuple(
        SimpleNamespace(insn=insn, mnemonic=insn.mnemonic, address=insn.address, size=insn.size)
        for insn in decoder.disasm(bytes.fromhex(code.replace(" ", "")), address)
    )


@pytest.mark.parametrize(
    ("extension_instruction", "expected"),
    (
        (
            _Instruction(
                0x1008,
                "sub",
                (_Operand(X86_OP_REG, reg=3), _Operand(X86_OP_REG, reg=3)),
                reg_names={3: "ah"},
                size=2,
            ),
            ByteReturnExtensionKind8616.ZERO_EXTEND_AL_TO_AX,
        ),
        (
            _decoded_window("98", 0x1008)[0],
            ByteReturnExtensionKind8616.SIGN_EXTEND_AL_TO_AX,
        ),
    ),
)
def test_linear_return_use_retains_byte_extension_until_ax_use(
    extension_instruction: _Instruction | SimpleNamespace,
    expected: ByteReturnExtensionKind8616,
) -> None:
    reg_names = {1: "sp", 2: "ax"}
    instructions = (
        _Instruction(0x1000, "call", size=5),
        _Instruction(
            0x1005,
            "add",
            (_Operand(X86_OP_REG, reg=1), _Operand(X86_OP_IMM, imm=4)),
            reg_names=reg_names,
            size=3,
        ),
        extension_instruction,
        _Instruction(
            0x100A,
            "push",
            (_Operand(X86_OP_REG, reg=2),),
            reg_names=reg_names,
        ),
    )

    fact = _linear_return_use_after_call_8616(instructions, 0, 0x1000, 0x1000)
    return_register, return_used, return_use_kind = _return_use_after_call(
        SimpleNamespace(),
        instructions,
        0,
        0x1000,
    )

    assert fact.verdict is CallerReturnUseVerdict8616.USED
    assert fact.kind is CallsiteReturnUseKind8616.VALUE
    assert fact.witness_instruction_addr == 0x100A
    assert fact.byte_extension is expected
    assert fact.byte_extension_instruction_addr == 0x1008
    assert fact.observed_value_view is AxValueView8616.AX
    assert fact.classified is True
    assert return_register == "ax"
    assert return_used is True
    assert return_use_kind is CallsiteReturnUseKind8616.VALUE


_RETURNED_ADDRESS_READ = "8b f0"  # mov si,ax: the caller reads the returned address


@pytest.mark.parametrize("barrier", [
    "83 c4 0a",  # add sp,10: caller cleanup
    "8d 7e ec",  # lea di,[bp-20]: the copy destination
    "bf d8 01",  # mov di,0x1d8
    "57",        # push di
])
def test_return_use_sees_through_instructions_that_leave_ax_untouched(barrier: str) -> None:
    """A caller reads the returned value after instructions that leave AX alone."""
    insns = _decoded_window("e8 33 ff " + barrier + " " + _RETURNED_ADDRESS_READ)
    reader_address = insns[-1].address

    return_register, return_used, return_use_kind = _return_use_after_call(
        SimpleNamespace(), insns, 0, 0x1000)
    fact = _linear_return_use_after_call_8616(insns, 0, 0x1000, 0x1000)

    assert (return_register, return_used, return_use_kind) == (
        "ax", True, CallsiteReturnUseKind8616.VALUE)
    assert fact.verdict is CallerReturnUseVerdict8616.USED
    assert fact.kind is CallsiteReturnUseKind8616.VALUE
    assert fact.witness_instruction_addr == reader_address


@pytest.mark.parametrize("barrier", [
    "d7",        # xlat
    "d4 0a",     # aam
    "27",        # daa
    "6c",        # insb
    "6e",        # outsb
    "cd 21",     # int 21h
    "f4",        # hlt
    "e8 00 00",  # a nested call
])
def test_return_use_stops_at_an_instruction_with_an_unproved_effect(barrier: str) -> None:
    """Nothing is proved about AX after an unreported accumulator effect or an unseen continuation."""
    insns = _decoded_window("e8 33 ff " + barrier + " " + _RETURNED_ADDRESS_READ)

    _register, return_used, _kind = _return_use_after_call(SimpleNamespace(), insns, 0, 0x1000)
    fact = _linear_return_use_after_call_8616(insns, 0, 0x1000, 0x1000)

    assert return_used is False
    assert fact.verdict is CallerReturnUseVerdict8616.UNUSED


# MDALIAS.EXE sub_1a67 (multidim_alias@msc51) from its fixed stack probe on: a
# four-iteration loop. The first loop test always enters the body, so the exit
# edge is taken only after the body replaced AX: the function never returns the
# probe's value.
_MDA_PROBE_CALL = 0x1A6D
_MDA_LOOP_HEAD = (
    "e8 d6 04"        # call 0x1f46: the fixed stack probe
    "57"              # push di
    "56"              # push si
    "c7 46 fe 00 00"  # mov word ptr [bp - 2], 0
    "e9 03 00"        # jmp 0x1a7d: loop test
    "ff 46 fe"        # inc word ptr [bp - 2]
    "83 7e fe 04"     # cmp word ptr [bp - 2], 4
    "7c 03"           # jl 0x1a86: loop body
    "e9 2c 00"        # jmp 0x1ab2: loop exit
)
_MDA_LOOP_BODY = (
    "8b 5e 08"        # mov bx, [bp + 8]
    "b1 03"           # mov cl, 3
    "d3 e3"           # shl bx, cl
    "8b 46 fe"        # mov ax, [bp - 2]: the body replaces the return register
    "d1 e0"           # shl ax, 1
    "03 d8"           # add bx, ax
    "8b 76 06"        # mov si, [bp + 6]
    "8b 00"           # mov ax, [bx + si]
    "03 46 0a"        # add ax, [bp + 0xa]
    "8b 5e 08"        # mov bx, [bp + 8]
    "b1 03"           # mov cl, 3
    "d3 e3"           # shl bx, cl
    "8b 4e fe"        # mov cx, [bp - 2]
    "d1 e1"           # shl cx, 1
    "03 d9"           # add bx, cx
    "8b 76 04"        # mov si, [bp + 4]
    "89 00"           # mov [bx + si], ax
    "e9 c8 ff"        # jmp 0x1a7a: loop increment
)
_MDA_EPILOGUE = "5e 5f 8b e5 5d c3"  # pop si; pop di; mov sp, bp; pop bp; ret


def test_summary_does_not_report_a_return_reached_past_a_conditional_branch() -> None:
    """The caller's return instruction proves a pass-through only in tail position.

    The bounded window follows one continuation of a conditional branch. A
    return it reaches that way is not evidence that the caller returns the
    callee's value, so the stack-probe owner still sees no use of the probe.
    """
    insns = _decoded_window(_MDA_LOOP_HEAD, _MDA_PROBE_CALL)
    epilogue = SimpleNamespace(
        capstone=SimpleNamespace(insns=_decoded_window(_MDA_EPILOGUE, 0x1AB2))
    )

    def block_for_addr(addr: int, **_kwargs: object) -> object:
        if addr == 0x1AB2:
            return epilogue
        raise KeyError(addr)

    function = SimpleNamespace(
        project=SimpleNamespace(factory=SimpleNamespace(block=block_for_addr))
    )

    assert _return_use_after_call(function, insns, 0, _MDA_PROBE_CALL) == (None, False, None)


def test_summary_reports_an_unconditional_pass_through() -> None:
    """A direct jump to the return keeps the pass-through the tail-call shape proves."""
    insns = _decoded_window("e8 33 ff e9 04 00 90 90 90 5d c3")  # call; jmp 0x100a; nop x3; pop bp; ret
    epilogue = SimpleNamespace(capstone=SimpleNamespace(insns=_decoded_window("5d c3", 0x100A)))

    function = SimpleNamespace(
        project=SimpleNamespace(factory=SimpleNamespace(block=lambda *_a, **_k: epilogue))
    )

    assert _return_use_after_call(function, insns, 0, 0x1000) == (
        "ax", True, CallsiteReturnUseKind8616.FUNCTION_RETURN,
    )


def test_census_scan_reads_every_continuation_of_a_conditional_branch() -> None:
    """One continuation of a conditional branch overwrites the register; the other reads it."""
    insns = _decoded_window("e8 33 ff 74 04 b8 01 00 c3 8b f0 c3")  # call; jz +4; mov ax,1; ret; mov si,ax; ret

    fact = _linear_return_use_after_call_8616(insns, 0, 0x1000, 0x1000)

    assert (fact.verdict, fact.kind, fact.witness_instruction_addr) == (
        CallerReturnUseVerdict8616.USED, CallsiteReturnUseKind8616.VALUE, 0x1009,
    )


def test_census_scan_proves_a_value_unused_only_when_every_continuation_overwrites_it() -> None:
    insns = _decoded_window("e8 33 ff 74 04 b8 01 00 c3 b8 02 00 c3")  # both continuations overwrite

    fact = _linear_return_use_after_call_8616(insns, 0, 0x1000, 0x1000)

    assert (fact.verdict, fact.kind) == (
        CallerReturnUseVerdict8616.UNUSED, CallsiteReturnUseKind8616.CLOBBERED,
    )
    assert fact.witness_instruction_addr == 0x1005


def test_census_scan_refuses_a_target_outside_the_decoded_range() -> None:
    """A conditional branch whose target is not decoded leaves one continuation unproved."""
    insns = _decoded_window("e8 33 ff 74 10 b8 01 00 c3")  # jz 0x1015 is not decoded

    fact = _linear_return_use_after_call_8616(insns, 0, 0x1000, 0x1000)

    assert (fact.verdict, fact.kind, fact.witness_instruction_addr) == (
        CallerReturnUseVerdict8616.UNKNOWN, None, 0x1003,
    )
    assert not fact.classified


def test_census_scan_refuses_when_a_continuation_leaves_the_decoded_range() -> None:
    """A continuation that runs past the decoded range proves nothing, even if the other closes."""
    insns = _decoded_window("e8 33 ff 74 fb")  # call; jz 0x1000: the target is the call, the fallthrough is undecoded

    fact = _linear_return_use_after_call_8616(insns, 0, 0x1000, 0x1000)

    assert (fact.verdict, fact.kind, fact.witness_instruction_addr) == (
        CallerReturnUseVerdict8616.UNKNOWN, None, None,
    )


def test_census_scan_keeps_a_pass_through_that_is_one_continuation_of_a_branch() -> None:
    """The census fact is about one caller path: the loop exit does return the register untouched.

    It names no reader, so the census resolves it through the caller's own
    callers; the bounded summary does not report it.
    """
    insns = (
        _decoded_window(_MDA_LOOP_HEAD, _MDA_PROBE_CALL)
        + _decoded_window(_MDA_LOOP_BODY, 0x1A86)
        + _decoded_window(_MDA_EPILOGUE, 0x1AB2)
    )

    fact = _linear_return_use_after_call_8616(insns, 0, 0x1A67, _MDA_PROBE_CALL)

    assert (fact.verdict, fact.kind, fact.witness_instruction_addr) == (
        CallerReturnUseVerdict8616.USED, CallsiteReturnUseKind8616.FUNCTION_RETURN, 0x1AB7,
    )


def test_census_scan_keeps_the_byte_extension_of_the_path_that_reads() -> None:
    """Each continuation carries the accumulator extension seen on its own path.

    The fallthrough clears AH and then overwrites AX; the taken branch reads
    the value without any extension.
    """
    insns = _decoded_window("e8 33 ff 74 06 28 e4 b8 01 00 c3 8b f0 c3")
    # call; jz 0x100b; sub ah,ah; mov ax,1; ret; mov si,ax; ret

    fact = _linear_return_use_after_call_8616(insns, 0, 0x1000, 0x1000)

    assert (fact.verdict, fact.kind, fact.witness_instruction_addr) == (
        CallerReturnUseVerdict8616.USED, CallsiteReturnUseKind8616.VALUE, 0x100B,
    )
    assert fact.byte_extension is None
    assert fact.byte_extension_instruction_addr is None
