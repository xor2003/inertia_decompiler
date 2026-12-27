"""Closed pointer-argument extents of a near-call callee (Semantics interpreter)."""

from dataclasses import replace
from types import SimpleNamespace

import pytest
from capstone import CS_AC_READ, CS_AC_WRITE, CS_ARCH_X86, CS_MODE_16, Cs
from capstone.x86_const import (
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_AX,
    X86_REG_BP,
    X86_REG_BX,
    X86_REG_CX,
    X86_REG_DI,
    X86_REG_DX,
    X86_REG_INVALID,
    X86_REG_SI,
    X86_REG_SP,
)

import inertia.semantics.pointer_parameter_access_spans as spans
from inertia.semantics.pointer_parameter_access_spans import (
    PointerParameterAccessSpan8616,
    PointerParameterAccessSpanFailure8616,
    PointerParameterStore8616,
    collect_pointer_parameter_access_spans_8616,
    collect_pointer_parameter_stores_8616,
    pointer_parameter_access_spans_by_offset_8616,
    pointer_parameter_store_slots_8616,
)

_ENTRY = 0x100
_CONTROL = {"jmp", "call", "ret", "jne", "je", "loop"}


def _reg(register: int, access: int = CS_AC_READ, size: int = 2) -> SimpleNamespace:
    return SimpleNamespace(type=X86_OP_REG, reg=register, access=access, size=size, imm=0)


def _imm(value: int, size: int = 2) -> SimpleNamespace:
    return SimpleNamespace(type=X86_OP_IMM, reg=X86_REG_INVALID, imm=value, access=0, size=size)


def _mem(
    base: int, *, disp: int = 0, index: int = X86_REG_INVALID, access: int = CS_AC_READ, size: int = 2,
) -> SimpleNamespace:
    return SimpleNamespace(
        type=X86_OP_MEM, reg=X86_REG_INVALID, imm=0, access=access, size=size,
        mem=SimpleNamespace(base=base, index=index, disp=disp),
    )


class _Program:
    """Lay duck-typed instructions out from one address and decode them as basic blocks."""

    def __init__(self) -> None:
        self._items: list[SimpleNamespace] = []

    def add(self, mnemonic: str, size: int, *operands: SimpleNamespace) -> int:
        """Append one instruction; return its address."""
        address = _ENTRY + sum(item.size for item in self._items)
        self._items.append(SimpleNamespace(address=address, size=size, mnemonic=mnemonic, op_str="", operands=operands))
        return address

    def decoder(self):
        """Return a block decoder that splits at control transfers and their targets."""
        leaders = {_ENTRY}
        for index, item in enumerate(self._items):
            if item.mnemonic not in _CONTROL:
                continue
            leaders.add(item.address)
            if index + 1 < len(self._items):
                leaders.add(self._items[index + 1].address)
            for operand in item.operands:
                if operand.type == X86_OP_IMM:
                    leaders.add(operand.imm)
        blocks: dict[int, tuple[SimpleNamespace, ...]] = {}
        current: list[SimpleNamespace] = []
        for item in self._items:
            if item.address in leaders and current:
                blocks[current[0].address] = tuple(current)
                current = []
            current.append(item)
        if current:
            blocks[current[0].address] = tuple(current)
        return blocks.get

    def retarget(self, instruction: int, target: int) -> None:
        """Point one direct control transfer at a laid-out address."""
        for item in self._items:
            if item.address == instruction:
                assert item.mnemonic in _CONTROL
                item.operands = (_imm(target),)
                return
        raise AssertionError(f"no instruction at {instruction:#x}")

    def prologue(self) -> None:
        """push bp; mov bp, sp; push di; push si (the frame a cdecl callee establishes)."""
        self.add("push", 1, _reg(X86_REG_BP))
        self.add("mov", 2, _reg(X86_REG_BP, CS_AC_WRITE), _reg(X86_REG_SP))
        self.add("push", 1, _reg(X86_REG_DI))
        self.add("push", 1, _reg(X86_REG_SI))

    def epilogue(self) -> None:
        """pop si; pop di; mov sp, bp; pop bp; ret."""
        self.add("pop", 1, _reg(X86_REG_SI, CS_AC_WRITE))
        self.add("pop", 1, _reg(X86_REG_DI, CS_AC_WRITE))
        self.add("mov", 2, _reg(X86_REG_SP, CS_AC_WRITE), _reg(X86_REG_BP))
        self.add("pop", 1, _reg(X86_REG_BP, CS_AC_WRITE))
        self.add("ret", 1)


def _walk(program: _Program, **limits):
    return spans._walk_8616(_ENTRY, program.decoder(), limits.get("window", 4096), limits.get("work_limit", 20000))


def _load(program: _Program, register: int, disp: int) -> None:
    program.add("mov", 3, _reg(register, CS_AC_WRITE), _mem(X86_REG_BP, disp=disp))


def _read(program: _Program, disp: int = 0, index: int = X86_REG_INVALID, base: int = X86_REG_BX) -> None:
    program.add("mov", 2, _reg(X86_REG_AX, CS_AC_WRITE), _mem(base, disp=disp, index=index))


def test_reads_through_the_first_argument_word_form_one_span() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    _read(program, 0)
    _load(program, X86_REG_BX, 4)
    program.add("add", 3, _reg(X86_REG_AX, CS_AC_READ | CS_AC_WRITE), _mem(X86_REG_BX, disp=2))
    program.epilogue()

    evidence = _walk(program)

    assert evidence.complete is True
    assert evidence.failure is None
    assert evidence.spans == (PointerParameterAccessSpan8616(4, 0, 4, 2, 0),)
    assert evidence.spans[0].width == 4
    assert evidence.stats.raw_fact_count == evidence.stats.classified_fact_count == 2
    assert evidence.stats.materialized_count == 1


def test_read_modify_write_counts_a_load_and_a_store() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    program.add("and", 3, _mem(X86_REG_BX, access=CS_AC_READ | CS_AC_WRITE), _imm(0xFEFF))
    program.add("mov", 3, _mem(X86_REG_BX, disp=1, access=CS_AC_WRITE, size=1), _reg(X86_REG_AX, size=1))
    program.epilogue()

    evidence = _walk(program)

    assert evidence.complete is True
    assert evidence.spans == (PointerParameterAccessSpan8616(4, 0, 2, 1, 2),)


def test_each_pointer_argument_word_keeps_its_own_extent() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    _load(program, X86_REG_SI, 6)
    program.add("add", 3, _reg(X86_REG_SI, CS_AC_READ | CS_AC_WRITE), _imm(4))
    _read(program, 0)
    _read(program, 0, base=X86_REG_SI)
    program.epilogue()

    evidence = _walk(program)

    assert evidence.complete is True
    assert evidence.spans == (
        PointerParameterAccessSpan8616(4, 0, 2, 1, 0),
        PointerParameterAccessSpan8616(6, 4, 6, 1, 0),
    )
    assert set(pointer_parameter_access_spans_by_offset_8616(evidence)) == {4, 6}


@pytest.mark.parametrize("adjust", ["add", "lea", "inc"])
def test_a_constant_displacement_from_the_argument_moves_the_span(adjust: str) -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    if adjust == "add":
        program.add("add", 3, _reg(X86_REG_BX, CS_AC_READ | CS_AC_WRITE), _imm(6))
    elif adjust == "lea":
        program.add("lea", 3, _reg(X86_REG_BX, CS_AC_WRITE), _mem(X86_REG_BX, disp=6))
    else:
        program.add("add", 3, _reg(X86_REG_BX, CS_AC_READ | CS_AC_WRITE), _imm(5))
        program.add("inc", 1, _reg(X86_REG_BX, CS_AC_READ | CS_AC_WRITE))
    _read(program, 0)
    program.epilogue()

    evidence = _walk(program)

    assert evidence.complete is True
    assert evidence.spans == (PointerParameterAccessSpan8616(4, 6, 8, 1, 0),)


def test_a_carrier_spilled_to_a_frame_slot_survives_the_reload() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    program.add("mov", 3, _mem(X86_REG_BP, disp=-2, access=CS_AC_WRITE), _reg(X86_REG_BX))
    program.add("call", 3, _imm(0x900))
    program.add("mov", 3, _reg(X86_REG_BX, CS_AC_WRITE), _imm(0))
    program.add("mov", 3, _reg(X86_REG_BX, CS_AC_WRITE), _mem(X86_REG_BP, disp=-2))
    _read(program, 2)
    program.epilogue()

    evidence = _walk(program)

    assert evidence.complete is True
    assert evidence.spans == (PointerParameterAccessSpan8616(4, 2, 4, 1, 0),)


def test_a_branch_join_keeps_one_equal_carrier_and_reads_on_both_arms() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    program.add("cmp", 2, _reg(X86_REG_AX), _imm(1))
    branch = program.add("jne", 2, _imm(0))
    _read(program, 2)
    skip = program.add("jmp", 3, _imm(0))
    _read(program, 0)
    program.epilogue()
    program.retarget(branch, skip + 3)
    program.retarget(skip, program._items[-5].address)

    evidence = _walk(program)

    assert evidence.complete is True
    assert evidence.spans == (PointerParameterAccessSpan8616(4, 0, 4, 2, 0),)


def test_a_join_of_two_displacements_refuses_the_later_access() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    program.add("cmp", 2, _reg(X86_REG_AX), _imm(1))
    branch = program.add("jne", 2, _imm(0))
    program.add("add", 3, _reg(X86_REG_BX, CS_AC_READ | CS_AC_WRITE), _imm(2))
    merge = program.add("mov", 2, _reg(X86_REG_AX, CS_AC_WRITE), _mem(X86_REG_BX))
    program.retarget(branch, merge)
    program.epilogue()

    evidence = _walk(program)

    assert evidence.complete is False
    assert evidence.failure is PointerParameterAccessSpanFailure8616.DERIVED_BASE


def test_a_call_result_may_be_a_pointer_and_refuses_as_a_base() -> None:
    program = _Program()
    program.prologue()
    program.add("call", 3, _imm(0x900))
    _read(program, 0, base=X86_REG_AX)
    program.epilogue()

    evidence = _walk(program)

    assert evidence.failure is PointerParameterAccessSpanFailure8616.DERIVED_BASE


def test_a_value_loaded_through_the_pointer_may_point_back_and_refuses() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    _read(program, 4)
    program.add("mov", 2, _reg(X86_REG_BX, CS_AC_WRITE), _reg(X86_REG_AX))
    _read(program, 0)
    program.epilogue()

    evidence = _walk(program)

    assert evidence.failure is PointerParameterAccessSpanFailure8616.DERIVED_BASE
    assert evidence.spans == ()


def test_an_indexed_access_through_the_pointer_refuses() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    _read(program, 0, index=X86_REG_SI)
    program.epilogue()

    assert _walk(program).failure is PointerParameterAccessSpanFailure8616.INDEXED_ACCESS
    evidence = _stores(program)
    assert evidence.complete
    assert evidence.indexed_read_slots == (4,)
    assert pointer_parameter_store_slots_8616(evidence) == {}
    assert evidence.stats.materialized_count == 0
    assert evidence.read_stats.materialized_count == 1
    missing = replace(evidence, indexed_read_slots=(), read_stats=replace(evidence.read_stats, materialized_count=0))
    assert not missing.complete
    assert pointer_parameter_store_slots_8616(missing) is None


def test_an_access_below_the_argument_address_refuses() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    program.add("sub", 3, _reg(X86_REG_BX, CS_AC_READ | CS_AC_WRITE), _imm(2))
    _read(program, 0)
    program.epilogue()

    assert _walk(program).failure is PointerParameterAccessSpanFailure8616.NEGATIVE_ACCESS
    assert _stores(program).indexed_read_slots == ()


def test_an_indirect_jump_refuses_the_extent() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    program.add("jmp", 2, _reg(X86_REG_AX))

    assert _walk(program).failure is PointerParameterAccessSpanFailure8616.INDIRECT_CONTROL


def test_an_instruction_outside_the_model_refuses() -> None:
    program = _Program()
    program.prologue()
    program.add("lar", 3, _reg(X86_REG_AX, CS_AC_WRITE), _reg(X86_REG_BX))

    assert _walk(program).failure is PointerParameterAccessSpanFailure8616.UNKNOWN_INSTRUCTION


@pytest.mark.parametrize("mnemonic", ["cwd", "cdq"])
def test_sign_extension_under_both_decoder_spellings_keeps_the_walk(mnemonic: str) -> None:
    # Capstone names the 16-bit sign extensions `cwde` and `cdq`; the model must know
    # both spellings, or a callee that widens an argument word refuses as unknown.
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    program.add("mov", 3, _reg(X86_REG_AX, CS_AC_WRITE), _mem(X86_REG_BX, disp=0))
    program.add(mnemonic, 1)
    program.add("mov", 2, _mem(X86_REG_BX, disp=2, access=CS_AC_WRITE), _reg(X86_REG_DX))
    program.epilogue()

    evidence = _walk(program)

    assert evidence.complete is True, evidence.failure
    assert evidence.spans == (PointerParameterAccessSpan8616(4, 0, 4, 1, 1),)


def test_a_frame_slot_addressed_through_bp_needs_the_frame() -> None:
    program = _Program()
    _load(program, X86_REG_BX, 4)

    assert _walk(program).failure is PointerParameterAccessSpanFailure8616.BP_WITHOUT_FRAME


def test_a_string_transfer_through_a_carrier_refuses() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_DI, 4)
    program.add("movsb", 1)
    program.epilogue()

    assert _walk(program).failure is PointerParameterAccessSpanFailure8616.STRING_ACCESS


def test_a_callee_without_pointer_access_closes_with_no_span() -> None:
    program = _Program()
    program.prologue()
    program.add("mov", 3, _reg(X86_REG_AX, CS_AC_WRITE), _mem(X86_REG_BP, disp=4))
    program.add("cmp", 3, _reg(X86_REG_AX), _imm(897))
    program.epilogue()

    evidence = _walk(program)

    assert evidence.complete is True
    assert evidence.spans == ()
    assert pointer_parameter_access_spans_by_offset_8616(evidence) == {}


def test_limits_refuse_instead_of_guessing() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    _read(program, 0)
    program.add("jmp", 3, _imm(_ENTRY + 0x2000))

    assert _walk(program).failure is PointerParameterAccessSpanFailure8616.TARGET_OUT_OF_WINDOW
    program._items[-1].operands = (_imm(program._items[0].address),)
    assert _walk(program, work_limit=4).failure is PointerParameterAccessSpanFailure8616.WORK_BUDGET
    assert _walk(program, window=8).failure is PointerParameterAccessSpanFailure8616.TARGET_OUT_OF_WINDOW


def test_an_undecodable_entry_is_a_typed_refusal() -> None:
    evidence = spans._walk_8616(_ENTRY, lambda _address: None, 4096, 20000)

    assert evidence.complete is False
    assert evidence.failure is PointerParameterAccessSpanFailure8616.ENTRY_UNDECODABLE
    assert evidence.instruction_count == 0
    assert pointer_parameter_access_spans_by_offset_8616(evidence) is None


def test_negative_addresses_refuse_before_decoding() -> None:
    evidence = collect_pointer_parameter_access_spans_8616(object(), -1)

    assert evidence.failure is PointerParameterAccessSpanFailure8616.ENTRY_UNDECODABLE


def test_real_callee_bytes_of_the_bitfield_score_function(monkeypatch: pytest.MonkeyPatch) -> None:
    """`mov bx,[bp+4]; mov ax,[bx] ... add ax,[bx+2] ... mov cx,[bx]` reads bytes 0..3."""
    code = bytes.fromhex(
        "558becb80000e8c5035756"          # push bp; mov bp,sp; mov ax,0; call; push di; push si
        "8b5e048b07b103d3e8251f00b103d3e0"  # mov bx,[bp+4]; mov ax,[bx]; shifts on ax
        "8b5e048b17b108d3ea83e2018aea2ac903c1"
        "8b5e04034702"                      # mov bx,[bp+4]; add ax,[bx+2]
        "8b5e048b0f83e10703c1"              # mov bx,[bp+4]; mov cx,[bx]; and cx,7; add ax,cx
        "e90000"                            # jmp to the epilogue
        "5e5f8be55dc3"
    )
    decoder = Cs(CS_ARCH_X86, CS_MODE_16)
    decoder.detail = True
    blocks: dict[int, list] = {}
    current: list = []
    for insn in decoder.disasm(code, _ENTRY):
        if not current:
            blocks[insn.address] = None
        current.append(insn)
        if insn.mnemonic in {"jmp", "call", "ret"} or insn.group(1):
            blocks[current[0].address] = tuple(current)
            current = []
    monkeypatch.setattr(
        spans, "decoded_block_instructions_8616",
        lambda _project, address, opt_level=0: blocks.get(address, ()),
    )

    evidence = collect_pointer_parameter_access_spans_8616(object(), _ENTRY)

    assert evidence.complete is True, (evidence.failure, evidence.stats, evidence.instruction_count)
    assert evidence.spans == (PointerParameterAccessSpan8616(4, 0, 4, 4, 0),)
    assert evidence.instruction_count == 33


def _stores(program: _Program):
    """Walk tolerantly and fold the access log into the store evidence."""
    return spans._stores_evidence_8616(_ENTRY, spans._walk_log_8616(_ENTRY, program.decoder(), 4096, 20000, True))


def _byte_register(register: int, access: int = CS_AC_READ) -> SimpleNamespace:
    return SimpleNamespace(type=X86_OP_REG, reg=register, access=access, size=1, imm=0)


def test_an_indexed_store_through_the_argument_word_names_that_word() -> None:
    """``mov [bx+si], al`` with SI the argument and BX a counter stores through that word at no known extent."""
    program = _Program()
    program.prologue()
    program.add("mov", 3, _reg(X86_REG_BX, CS_AC_WRITE), _imm(0))
    _load(program, X86_REG_SI, 4)
    program.add("mov", 2, _mem(X86_REG_BX, index=X86_REG_SI, access=CS_AC_WRITE, size=1), _byte_register(X86_REG_AX))
    program.epilogue()

    evidence = _stores(program)

    assert evidence.complete is True and evidence.failure is None
    assert evidence.stores == (PointerParameterStore8616(4, 1),)
    assert evidence.derived_stores == 0
    assert evidence.stats.raw_fact_count == evidence.stats.classified_fact_count == 1
    assert evidence.stats.materialized_count == 1 and evidence.stats.failure_count == 0
    assert pointer_parameter_store_slots_8616(evidence) == {4: 1}
    # The extent stays unknown to the strict walk.
    assert _walk(program).failure is PointerParameterAccessSpanFailure8616.INDEXED_ACCESS


def test_an_argument_word_in_the_index_register_is_named_too() -> None:
    """``mov [counter + dst], al``: the word may be the index while the base is a plain counter."""
    program = _Program()
    program.prologue()
    _load(program, X86_REG_SI, 6)
    program.add("mov", 3, _reg(X86_REG_BX, CS_AC_WRITE), _imm(4))
    program.add("mov", 2, _mem(X86_REG_BX, index=X86_REG_SI, access=CS_AC_WRITE, size=1), _byte_register(X86_REG_AX))
    program.epilogue()

    evidence = _stores(program)

    assert evidence.complete is True
    assert evidence.stores == (PointerParameterStore8616(6, 1),)


def test_a_pointer_bumped_in_a_loop_stores_through_an_unnamed_word() -> None:
    """The exact first-iteration store keeps its word; the later store through the bumped pointer is derived."""
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    program.add("mov", 3, _reg(X86_REG_CX, CS_AC_WRITE), _imm(4))
    body = program.add("mov", 2, _mem(X86_REG_BX, access=CS_AC_WRITE, size=1), _byte_register(X86_REG_AX))
    program.add("inc", 1, _reg(X86_REG_BX, CS_AC_READ | CS_AC_WRITE))
    program.add("dec", 1, _reg(X86_REG_CX, CS_AC_READ | CS_AC_WRITE))
    branch = program.add("jne", 2, _imm(0))
    program.epilogue()
    program.retarget(branch, body)

    evidence = _stores(program)

    assert evidence.complete is True and evidence.failure is None
    assert evidence.stores == (PointerParameterStore8616(4, 1),)
    assert evidence.derived_stores == 1
    assert pointer_parameter_store_slots_8616(evidence) == {4: 1, None: 1}
    assert _walk(program).failure is PointerParameterAccessSpanFailure8616.DERIVED_BASE


def test_a_callee_that_only_loads_through_the_pointer_proves_no_store() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    _read(program, 0)
    program.epilogue()

    evidence = _stores(program)

    assert evidence.complete is True
    assert evidence.stores == () and evidence.derived_stores == 0
    assert pointer_parameter_store_slots_8616(evidence) == {}


def test_three_operand_imul_keeps_only_derived_pointer_store_evidence() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    program.add("imul", 3, _reg(X86_REG_BX, CS_AC_WRITE), _reg(X86_REG_BX), _imm(3, size=1))
    program.add("mov", 2, _mem(X86_REG_BX, access=CS_AC_WRITE), _reg(X86_REG_AX))
    program.epilogue()

    evidence = _stores(program)

    assert evidence.complete is True
    assert evidence.stores == ()
    assert evidence.derived_stores == 1


def test_exact_stores_keep_their_argument_words_and_sites() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    _load(program, X86_REG_SI, 6)
    program.add("mov", 2, _mem(X86_REG_BX, access=CS_AC_WRITE), _reg(X86_REG_AX))
    program.add("mov", 2, _mem(X86_REG_SI, disp=2, access=CS_AC_WRITE), _reg(X86_REG_AX))
    program.add("mov", 2, _mem(X86_REG_SI, access=CS_AC_READ), _reg(X86_REG_AX))
    program.epilogue()

    evidence = _stores(program)

    assert evidence.stores == (PointerParameterStore8616(4, 1), PointerParameterStore8616(6, 1))
    assert evidence.derived_stores == 0
    assert evidence.stats.raw_fact_count == 2 and evidence.stats.materialized_count == 2


def test_a_string_store_through_a_carrier_names_its_word() -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_DI, 4)
    program.add("stosb", 1)
    program.epilogue()

    evidence = _stores(program)

    assert evidence.complete is True
    assert evidence.stores == (PointerParameterStore8616(4, 1),)


@pytest.mark.parametrize(
    ("mnemonic", "operands", "failure"),
    [
        ("jmp", (_reg(X86_REG_AX),), PointerParameterAccessSpanFailure8616.INDIRECT_CONTROL),
        ("lar", (_reg(X86_REG_AX, CS_AC_WRITE), _reg(X86_REG_BX)), PointerParameterAccessSpanFailure8616.UNKNOWN_INSTRUCTION),
    ],
)
def test_any_other_refusal_keeps_the_store_evidence_unknown(mnemonic: str, operands: tuple, failure) -> None:
    program = _Program()
    program.prologue()
    _load(program, X86_REG_BX, 4)
    program.add(mnemonic, 2, *operands)

    evidence = _stores(program)

    assert evidence.complete is False and evidence.failure is failure
    assert evidence.stores == ()
    assert pointer_parameter_store_slots_8616(evidence) is None


def test_the_store_collector_refuses_a_request_without_an_entry() -> None:
    evidence = collect_pointer_parameter_stores_8616(object(), -1)

    assert evidence.complete is False
    assert evidence.failure is PointerParameterAccessSpanFailure8616.ENTRY_UNDECODABLE
    assert pointer_parameter_store_slots_8616(evidence) is None


def test_the_store_collector_decodes_the_real_callee(monkeypatch: pytest.MonkeyPatch) -> None:
    """``mov si,[bp+4]; mov [bx+si], al`` — the msc51 ``fill_bytes`` store shape over real bytes."""
    code = bytes.fromhex(
        "558bec"              # push bp; mov bp,sp
        "8b7604"              # mov si,[bp+4]
        "8b4efc"              # mov cx,[bp-4]
        "8804"                # mov [si], al
        "46"                  # inc si
        "49"                  # dec cx
        "75fa"                # jne -6
        "5dc3"                # pop bp; ret
    )
    decoder = Cs(CS_ARCH_X86, CS_MODE_16)
    decoder.detail = True
    decoded = list(decoder.disasm(code, _ENTRY))
    leaders = {_ENTRY}
    for index, insn in enumerate(decoded):
        if insn.mnemonic not in _CONTROL:
            continue
        leaders.add(insn.address)
        if index + 1 < len(decoded):
            leaders.add(decoded[index + 1].address)
        leaders.update(operand.imm for operand in insn.operands if operand.type == X86_OP_IMM)
    blocks: dict[int, list] = {}
    current: list = []
    for insn in decoded:
        if insn.address in leaders and current:
            blocks[current[0].address] = tuple(current)
            current = []
        current.append(insn)
    if current:
        blocks[current[0].address] = tuple(current)
    monkeypatch.setattr(
        spans, "decoded_block_instructions_8616",
        lambda _project, address, opt_level=0: blocks.get(address, ()),
    )

    evidence = collect_pointer_parameter_stores_8616(object(), _ENTRY)

    assert evidence.complete is True, (evidence.failure, evidence.stats)
    assert evidence.stores == (PointerParameterStore8616(4, 1),)
    assert evidence.derived_stores == 1
    assert pointer_parameter_store_slots_8616(evidence) == {4: 1, None: 1}
    strict = collect_pointer_parameter_access_spans_8616(object(), _ENTRY)
    assert strict.failure is PointerParameterAccessSpanFailure8616.DERIVED_BASE
