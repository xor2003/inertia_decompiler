from __future__ import annotations

from types import SimpleNamespace

from angr.errors import SimEngineError

import inertia.semantics.terminal_register_returns as terminal_register_returns
from inertia.semantics.branch_target_return import TerminalAxReturnEffectKind8616
from inertia.semantics.terminal_register_returns import (
    TerminalAxReturnEvidence8616,
    TerminalAxReturnLane8616,
    TerminalReturnStorageState8616,
    collect_terminal_ax_return_evidence_8616,
    terminal_ax_return_lane_states_8616,
)
from inertia.semantics.terminal_return_storage import (
    TerminalReturnStorage8616,
    consistent_terminal_return_storage_8616,
)


class _Factory:
    def __init__(self, blocks: dict[int, object]) -> None:
        self.blocks = blocks
        self.calls: list[int] = []

    def block(self, address: int, *, opt_level: int) -> object:
        assert opt_level == 0
        self.calls.append(address)
        return self.blocks[address]


def _insn(address: int, mnemonic: str, *, size: int = 1, target: int | None = None) -> object:
    operands = () if target is None else (SimpleNamespace(type=2, imm=target),)
    return SimpleNamespace(address=address, size=size, mnemonic=mnemonic, operands=operands)


def test_terminal_ax_paths_start_at_function_entry_and_follow_call_fallthrough(monkeypatch) -> None:
    entry = _insn(0x1000, "call", size=5)
    write_ax = _insn(0x1005, "mov")
    jump = _insn(0x1006, "jmp", target=0x1010)
    terminal = _insn(0x1010, "ret")
    blocks = {
        0x1000: SimpleNamespace(capstone=SimpleNamespace(insns=(entry,))),
        0x1005: SimpleNamespace(capstone=SimpleNamespace(insns=(write_ax, jump))),
        0x1010: SimpleNamespace(capstone=SimpleNamespace(insns=(terminal,))),
    }
    project = SimpleNamespace(factory=_Factory(blocks))
    function = SimpleNamespace(addr=0x1000, block_addrs_set=set(blocks))

    def _effect(insn: object) -> object:
        if insn is entry:
            return SimpleNamespace(kind=TerminalAxReturnEffectKind8616.CALL_CLOBBER, dst_reg=None)
        return SimpleNamespace(
            kind=TerminalAxReturnEffectKind8616.OTHER,
            dst_reg="ax" if insn is write_ax else None,
        )

    monkeypatch.setattr(terminal_register_returns, "terminal_ax_return_effect_8616", _effect)

    states = terminal_ax_return_lane_states_8616(project, function)

    assert states == frozenset({TerminalAxReturnLane8616.WORD})


def test_terminal_ax_evidence_closes_mixed_defined_and_undefined_return_paths(monkeypatch) -> None:
    branch = _insn(0x1000, "je", size=2, target=0x1010)
    write_ax = _insn(0x1002, "mov")
    value_jump = _insn(0x1003, "jmp", target=0x1020)
    empty_jump = _insn(0x1010, "jmp", target=0x1020)
    terminal = _insn(0x1020, "ret")
    blocks = {
        0x1000: SimpleNamespace(capstone=SimpleNamespace(insns=(branch,))),
        0x1002: SimpleNamespace(capstone=SimpleNamespace(insns=(write_ax, value_jump))),
        0x1010: SimpleNamespace(capstone=SimpleNamespace(insns=(empty_jump,))),
        0x1020: SimpleNamespace(capstone=SimpleNamespace(insns=(terminal,))),
    }
    project = SimpleNamespace(factory=_Factory(blocks))
    function = SimpleNamespace(addr=0x1000, block_addrs_set=set(blocks))

    monkeypatch.setattr(
        terminal_register_returns,
        "terminal_ax_return_effect_8616",
        lambda insn: SimpleNamespace(
            kind=TerminalAxReturnEffectKind8616.OTHER,
            dst_reg="ax" if insn is write_ax else None,
        ),
    )

    evidence = collect_terminal_ax_return_evidence_8616(project, function)

    assert evidence.states == frozenset({TerminalAxReturnLane8616.NONE, TerminalAxReturnLane8616.WORD})
    assert evidence.raw_fact_count == 2
    assert evidence.normalized_fact_count == 2
    assert evidence.classified_fact_count == 2
    assert evidence.materialized_count == 2
    assert evidence.failure_count == 0
    assert evidence.proves_missing_value_path is True

    repeated = collect_terminal_ax_return_evidence_8616(project, function)

    assert repeated == evidence
    assert len(project.factory.calls) == len(blocks)
    assert set(project.factory.calls) == set(blocks)


def test_terminal_ax_evidence_reuses_semantic_classification(monkeypatch) -> None:
    terminal = _insn(0x1000, "ret")
    block = SimpleNamespace(
        addr=0x1000,
        size=1,
        capstone=SimpleNamespace(insns=(terminal,)),
    )
    project = SimpleNamespace(factory=_Factory({0x1000: block}))
    function = SimpleNamespace(
        addr=0x1000,
        size=1,
        blocks=(block,),
        block_addrs_set={0x1000},
    )
    effect_count = 0

    def _effect(_insn: object) -> object:
        nonlocal effect_count
        effect_count += 1
        return SimpleNamespace(kind=TerminalAxReturnEffectKind8616.OTHER, dst_reg=None)

    monkeypatch.setattr(terminal_register_returns, "terminal_ax_return_effect_8616", _effect)

    first = collect_terminal_ax_return_evidence_8616(project, function)
    second = collect_terminal_ax_return_evidence_8616(project, function)

    assert first == second
    assert project.factory.calls == [0x1000]
    assert effect_count == 1


def test_terminal_ax_evidence_memoizes_equal_states_across_branch_diamonds(monkeypatch) -> None:
    """Reconverged equal lane states must not expand every syntactic CFG path."""
    diamond_count = 18
    blocks: dict[int, object] = {}
    for index in range(diamond_count):
        branch_addr = 0x1000 + index * 0x10
        next_addr = 0x1000 + (index + 1) * 0x10
        blocks[branch_addr] = SimpleNamespace(
            capstone=SimpleNamespace(
                insns=(_insn(branch_addr, "je", size=2, target=branch_addr + 4),)
            )
        )
        blocks[branch_addr + 2] = SimpleNamespace(
            capstone=SimpleNamespace(
                insns=(_insn(branch_addr + 2, "jmp", target=next_addr),)
            )
        )
        blocks[branch_addr + 4] = SimpleNamespace(
            capstone=SimpleNamespace(
                insns=(_insn(branch_addr + 4, "jmp", target=next_addr),)
            )
        )
    terminal_addr = 0x1000 + diamond_count * 0x10
    blocks[terminal_addr] = SimpleNamespace(
        capstone=SimpleNamespace(insns=(_insn(terminal_addr, "ret"),))
    )
    project = SimpleNamespace(factory=_Factory(blocks))
    function = SimpleNamespace(addr=0x1000, block_addrs_set=set(blocks))
    effect_count = 0

    def _effect(_insn: object) -> object:
        nonlocal effect_count
        effect_count += 1
        return SimpleNamespace(kind=TerminalAxReturnEffectKind8616.OTHER, dst_reg=None)

    monkeypatch.setattr(terminal_register_returns, "terminal_ax_return_effect_8616", _effect)

    evidence = collect_terminal_ax_return_evidence_8616(project, function)

    assert evidence.complete is True
    assert evidence.states == frozenset({TerminalAxReturnLane8616.NONE})
    assert evidence.raw_fact_count == evidence.materialized_count == 1
    assert effect_count == len(blocks)


def test_terminal_ax_evidence_invalidates_changed_block_surface() -> None:
    jump = _insn(0x1000, "jmp", target=0x1010)
    terminal = _insn(0x1010, "ret")
    entry_block = SimpleNamespace(
        addr=0x1000,
        size=1,
        capstone=SimpleNamespace(insns=(jump,)),
    )
    terminal_block = SimpleNamespace(
        addr=0x1010,
        size=1,
        capstone=SimpleNamespace(insns=(terminal,)),
    )
    project = SimpleNamespace(
        factory=_Factory({0x1000: entry_block, 0x1010: terminal_block})
    )
    function = SimpleNamespace(
        addr=0x1000,
        size=1,
        blocks=(entry_block,),
        block_addrs_set={0x1000},
    )

    incomplete = collect_terminal_ax_return_evidence_8616(project, function)
    function.size = 0x11
    function.blocks = (entry_block, terminal_block)
    function.block_addrs_set = {0x1000, 0x1010}
    complete = collect_terminal_ax_return_evidence_8616(project, function)

    assert not incomplete.complete
    assert complete.complete
    assert project.factory.calls.count(0x1000) == 1
    assert project.factory.calls.count(0x1010) == 1


def test_terminal_storage_refuses_mixed_call_output_and_explicit_ax_paths(monkeypatch) -> None:
    branch = _insn(0x1000, "je", size=2, target=0x1010)
    write_ax = _insn(0x1002, "mov")
    value_ret = _insn(0x1003, "ret")
    call = _insn(0x1010, "call")
    call_ret = _insn(0x1011, "ret")
    blocks = {
        0x1000: SimpleNamespace(capstone=SimpleNamespace(insns=(branch,))),
        0x1002: SimpleNamespace(capstone=SimpleNamespace(insns=(write_ax, value_ret))),
        0x1010: SimpleNamespace(capstone=SimpleNamespace(insns=(call, call_ret))),
    }
    project = SimpleNamespace(factory=_Factory(blocks))
    function = SimpleNamespace(addr=0x1000, block_addrs_set=set(blocks))

    def _effect(insn: object) -> object:
        if insn is call:
            return SimpleNamespace(kind=TerminalAxReturnEffectKind8616.CALL_CLOBBER, dst_reg=None)
        return SimpleNamespace(
            kind=TerminalAxReturnEffectKind8616.OTHER,
            dst_reg="ax" if insn is write_ax else None,
        )

    monkeypatch.setattr(terminal_register_returns, "terminal_ax_return_effect_8616", _effect)

    evidence = collect_terminal_ax_return_evidence_8616(project, function)

    assert evidence.complete is True
    assert {state.call_output_only for state in evidence.storage_states} == {False, True}
    assert consistent_terminal_return_storage_8616(evidence) is None


def test_terminal_storage_classifies_only_call_output_paths() -> None:
    evidence = TerminalAxReturnEvidence8616(
        frozenset(
            {
                TerminalReturnStorageState8616(
                    TerminalAxReturnLane8616.WORD,
                    False,
                    TerminalAxReturnLane8616.WORD,
                )
            }
        ),
        1,
        1,
        1,
        1,
        0,
    )

    assert (
        consistent_terminal_return_storage_8616(evidence)
        is TerminalReturnStorage8616.CALL_OUTPUT
    )


def test_terminal_storage_excludes_call_derived_high_lane_after_al_write(monkeypatch) -> None:
    call = _insn(0x1000, "call")
    write_al = _insn(0x1001, "mov")
    terminal = _insn(0x1002, "ret")
    blocks = {
        0x1000: SimpleNamespace(capstone=SimpleNamespace(insns=(call, write_al, terminal))),
    }
    project = SimpleNamespace(factory=_Factory(blocks))
    function = SimpleNamespace(addr=0x1000, block_addrs_set=set(blocks))

    def _effect(insn: object) -> object:
        if insn is call:
            return SimpleNamespace(kind=TerminalAxReturnEffectKind8616.CALL_CLOBBER, dst_reg=None)
        return SimpleNamespace(
            kind=TerminalAxReturnEffectKind8616.OTHER,
            dst_reg="al" if insn is write_al else None,
        )

    monkeypatch.setattr(terminal_register_returns, "terminal_ax_return_effect_8616", _effect)

    evidence = collect_terminal_ax_return_evidence_8616(project, function)
    state = next(iter(evidence.storage_states))

    assert state.ax_lanes is TerminalAxReturnLane8616.WORD
    assert state.call_output_lanes is TerminalAxReturnLane8616.HIGH
    assert state.explicit_ax_lanes is TerminalAxReturnLane8616.LOW
    assert consistent_terminal_return_storage_8616(evidence) is TerminalReturnStorage8616.AL


def test_balanced_entry_push_and_epilogue_pop_preserve_ax_return_storage(monkeypatch) -> None:
    register_ax = 1

    def _register_insn(address: int, mnemonic: str) -> object:
        return SimpleNamespace(
            address=address,
            size=1,
            mnemonic=mnemonic,
            operands=(SimpleNamespace(type=1, reg=register_ax),),
            reg_name=lambda reg: "ax" if reg == register_ax else "",
        )

    push_ax = _register_insn(0x1000, "push")
    write_ax = _register_insn(0x1001, "mov")
    pop_ax = _register_insn(0x1002, "pop")
    terminal = _insn(0x1003, "ret")
    blocks = {
        0x1000: SimpleNamespace(capstone=SimpleNamespace(insns=(push_ax, write_ax, pop_ax, terminal))),
    }
    project = SimpleNamespace(factory=_Factory(blocks))
    function = SimpleNamespace(addr=0x1000, block_addrs_set=set(blocks))
    monkeypatch.setattr(
        terminal_register_returns,
        "terminal_ax_return_effect_8616",
        lambda insn: SimpleNamespace(
            kind=TerminalAxReturnEffectKind8616.OTHER,
            dst_reg="ax" if insn is write_ax or insn is pop_ax else None,
        ),
    )

    evidence = collect_terminal_ax_return_evidence_8616(project, function)

    assert evidence.states == frozenset({TerminalAxReturnLane8616.NONE})
    assert consistent_terminal_return_storage_8616(evidence) is TerminalReturnStorage8616.NONE


def test_terminal_wide_return_requires_every_terminal_path(monkeypatch) -> None:
    branch = _insn(0x1000, "je", size=2, target=0x1010)
    wide_ax = _insn(0x1002, "mov")
    wide_dx = _insn(0x1003, "mov")
    wide_ret = _insn(0x1004, "ret")
    word_ax = _insn(0x1010, "mov")
    word_ret = _insn(0x1011, "ret")
    blocks = {
        0x1000: SimpleNamespace(capstone=SimpleNamespace(insns=(branch,))),
        0x1002: SimpleNamespace(capstone=SimpleNamespace(insns=(wide_ax, wide_dx, wide_ret))),
        0x1010: SimpleNamespace(capstone=SimpleNamespace(insns=(word_ax, word_ret))),
    }
    project = SimpleNamespace(factory=_Factory(blocks))
    function = SimpleNamespace(addr=0x1000, block_addrs_set=set(blocks))

    monkeypatch.setattr(
        terminal_register_returns,
        "terminal_ax_return_effect_8616",
        lambda insn: SimpleNamespace(
            kind=TerminalAxReturnEffectKind8616.OTHER,
            dst_reg="dx"
            if insn is wide_dx
            else "ax"
            if insn is wide_ax or insn is word_ax
            else None,
        ),
    )

    evidence = collect_terminal_ax_return_evidence_8616(project, function)

    assert evidence.complete is True
    assert evidence.proves_wide_return is False
    assert {state.dx_ax_pair_proven for state in evidence.storage_states} == {False, True}


def test_terminal_lane_projection_refuses_incomplete_successor_census(monkeypatch) -> None:
    branch = _insn(0x1000, "je", size=2, target=0x1010)
    write_ax = _insn(0x1002, "mov")
    terminal = _insn(0x1003, "ret")
    blocks = {
        0x1000: SimpleNamespace(capstone=SimpleNamespace(insns=(branch,))),
        0x1002: SimpleNamespace(capstone=SimpleNamespace(insns=(write_ax, terminal))),
    }
    project = SimpleNamespace(factory=_Factory(blocks))
    function = SimpleNamespace(addr=0x1000, block_addrs_set=set(blocks))
    monkeypatch.setattr(
        terminal_register_returns,
        "terminal_ax_return_effect_8616",
        lambda insn: SimpleNamespace(
            kind=TerminalAxReturnEffectKind8616.OTHER,
            dst_reg="ax" if insn is write_ax else None,
        ),
    )

    evidence = collect_terminal_ax_return_evidence_8616(project, function)

    assert evidence.complete is False
    assert evidence.states == frozenset({TerminalAxReturnLane8616.WORD})
    assert terminal_ax_return_lane_states_8616(project, function) == frozenset()


def test_terminal_register_return_refuses_inaccessible_decode() -> None:
    class _MissingFactory:
        def block(self, _address: int, *, opt_level: int) -> object:
            assert opt_level == 0
            raise SimEngineError("No bytes in memory")

    evidence = collect_terminal_ax_return_evidence_8616(
        SimpleNamespace(factory=_MissingFactory()),
        SimpleNamespace(addr=0x11222, block_addrs_set={0x11222}),
    )

    assert evidence.complete is False
    assert evidence.raw_fact_count == evidence.failure_count == 1


def test_exact_terminal_storage_distinguishes_ax_from_dx_ax() -> None:
    word = TerminalAxReturnEvidence8616(
        frozenset({TerminalReturnStorageState8616(TerminalAxReturnLane8616.WORD, False)}),
        1,
        1,
        1,
        1,
        0,
    )
    wide = TerminalAxReturnEvidence8616(
        frozenset({TerminalReturnStorageState8616(TerminalAxReturnLane8616.WORD, True)}),
        1,
        1,
        1,
        1,
        0,
    )

    assert consistent_terminal_return_storage_8616(word) is TerminalReturnStorage8616.AX
    assert consistent_terminal_return_storage_8616(wide) is TerminalReturnStorage8616.DX_AX


def test_exact_terminal_storage_refuses_mixed_or_incomplete_paths() -> None:
    mixed = TerminalAxReturnEvidence8616(
        frozenset(
            {
                TerminalReturnStorageState8616(TerminalAxReturnLane8616.LOW, False),
                TerminalReturnStorageState8616(TerminalAxReturnLane8616.WORD, False),
            }
        ),
        2,
        2,
        2,
        2,
        0,
    )
    incomplete = TerminalAxReturnEvidence8616(
        frozenset({TerminalReturnStorageState8616(TerminalAxReturnLane8616.WORD, False)}),
        2,
        1,
        1,
        1,
        1,
    )

    assert consistent_terminal_return_storage_8616(mixed) is None
    assert consistent_terminal_return_storage_8616(incomplete) is None


# add_u32 of the ulong carry probe as MS C 5.1 emits it: `mov ax,[bp+4]; mov dx,[bp+6];
# add ax,[bp+8]; adc dx,[bp+10]; and ax,0xffff; and dx,0xffff; jmp epilogue`.
_ADD_U32_BODY_8616 = bytes.fromhex(
    "558becb80000e85d0557568b46048b560603460813560a25ffff83e2ffe900005e5f8be55dc3"
)
_ADD_U32_BLOCKS_8616 = {0x1F60, 0x1F69, 0x1F80}


def _decoded_census(code: bytes) -> TerminalAxReturnEvidence8616:
    """Collect the terminal census of one body decoded from its image bytes."""
    from inertia.cli.project_loading import _build_project_from_bytes

    project = _build_project_from_bytes(code, base_addr=0x1F60, entry_point=0x1F60)
    function = SimpleNamespace(addr=0x1F60, block_addrs_set=set(_ADD_U32_BLOCKS_8616))
    return collect_terminal_ax_return_evidence_8616(project, function)


def _decode_8616(code: bytes) -> tuple[object, ...]:
    """Decode 16-bit instructions with operand detail."""
    from capstone import CS_ARCH_X86, CS_MODE_16, Cs

    decoder = Cs(CS_ARCH_X86, CS_MODE_16)
    decoder.detail = True
    return tuple(decoder.disasm(code, 0x1000))


def test_identity_masks_keep_the_proven_wide_return() -> None:
    """`and ax,0xffff; and dx,0xffff` after `add/adc` keeps the DX:AX carrier pair."""
    evidence = _decoded_census(_ADD_U32_BODY_8616)

    assert evidence.complete is True
    assert evidence.storage_states == frozenset(
        {TerminalReturnStorageState8616(TerminalAxReturnLane8616.WORD, True)}
    )
    assert evidence.proves_wide_return is True


def test_value_changing_masks_still_end_the_wide_return() -> None:
    """A mask that changes AX or DX is a new definition: the carrier pair ends there."""
    body = _ADD_U32_BODY_8616
    ax_mask = body.index(bytes.fromhex("25ffff"))
    dx_mask = body.index(bytes.fromhex("83e2ff"))

    for changed in (
        body[:ax_mask] + bytes.fromhex("25feff") + body[ax_mask + 3:],  # and ax,0xfffe
        body[:dx_mask] + bytes.fromhex("83e27f") + body[dx_mask + 3:],  # and dx,0x007f
    ):
        evidence = _decoded_census(changed)

        assert evidence.complete is True
        assert evidence.storage_states == frozenset(
            {TerminalReturnStorageState8616(TerminalAxReturnLane8616.WORD, False)}
        )
        assert evidence.proves_wide_return is False


def test_self_preserved_register_accepts_only_value_keeping_masks() -> None:
    """Only a mask that provably keeps the register's value is an identity write."""
    from inertia.semantics.return_effect_operands import _self_preserved_register_8616

    keeping = {
        bytes.fromhex("25ffff"): "ax",  # and ax,0xffff
        bytes.fromhex("83e2ff"): "dx",  # and dx,0xffff (sign-extended imm8)
        bytes.fromhex("80e4ff"): "ah",  # and ah,0xff
        bytes.fromhex("24ff"): "al",  # and al,0xff
        bytes.fromhex("0d0000"): "ax",  # or ax,0
        bytes.fromhex("83f200"): "dx",  # xor dx,0
        bytes.fromhex("23c0"): "ax",  # and ax,ax
        bytes.fromhex("0bd2"): "dx",  # or dx,dx
    }
    changing = (
        bytes.fromhex("25feff"),  # and ax,0xfffe
        bytes.fromhex("0d0100"),  # or ax,1
        bytes.fromhex("31c0"),  # xor ax,ax clears the register
        bytes.fromhex("23d0"),  # and ax,dx
        bytes.fromhex("83e1ff"),  # and cx,0xffff: no return carrier
        bytes.fromhex("050000"),  # add ax,0 is not a mask
        bytes.fromhex("234604"),  # and ax,[bp+4]
    )

    for code, register in keeping.items():
        (insn,) = _decode_8616(code)
        assert _self_preserved_register_8616(insn, insn.mnemonic, tuple(insn.operands)) == register
    for code in changing:
        (insn,) = _decode_8616(code)
        assert _self_preserved_register_8616(insn, insn.mnemonic, tuple(insn.operands)) is None


def _decoded_census_at(code: bytes, base: int, block_offsets: tuple[int, ...]) -> TerminalAxReturnEvidence8616:
    """Collect the terminal census of one body decoded at ``base`` over its block offsets."""
    from inertia.cli.project_loading import _build_project_from_bytes

    project = _build_project_from_bytes(code, base_addr=base, entry_point=base)
    function = SimpleNamespace(addr=base, block_addrs_set={base + offset for offset in block_offsets})
    return collect_terminal_ax_return_evidence_8616(project, function)


# push bp; mov bp,sp; mov ax,[bp+6]; mov dx,[bp+4]; cmp ax,[bp+0xa]; jl 0x222f; jne 0x2227;
# cmp dx,[bp+8]; jb 0x222f; mov dx,[bp+6]; mov ax,[bp+4]; jmp 0x2237; mov dx,[bp+0xa];
# mov ax,[bp+8]; jmp 0x222d; pop bp; ret
_SELECT_MAX_BODY_8616 = bytes.fromhex("558bec8b46068b56043b460a7c0f75053b560872088b56068b4604eb088b560a8b4608ebf65dc3")
# The block set the CFG hands over: no block starts at the `jmp 0x2237` (0x222d)
# that the second tail jumps to.
_SELECT_MAX_BLOCK_OFFSETS_8616 = (0x0, 0xE, 0x10, 0x15, 0x1D, 0x25)


def test_dx_then_ax_stack_moves_prove_the_wide_return() -> None:
    """Borland returns a 32-bit value with `mov dx,high` before `mov ax,low`."""
    evidence = _decoded_census_at(_SELECT_MAX_BODY_8616, 0x2212, _SELECT_MAX_BLOCK_OFFSETS_8616)

    assert evidence.complete is True
    assert evidence.storage_states == frozenset({TerminalReturnStorageState8616(TerminalAxReturnLane8616.WORD, True)})
    assert evidence.proves_wide_return is True


def test_dx_then_ax_byte_moves_complete_the_pair() -> None:
    """The AX word written by two byte moves after a DX move is still a full carrier."""
    body = bytes.fromhex("8b56068a46048a6605c3")  # mov dx,[bp+6]; mov al,[bp+4]; mov ah,[bp+5]; ret

    evidence = _decoded_census_at(body, 0x1000, (0x0,))

    assert evidence.complete is True
    assert evidence.storage_states == frozenset({TerminalReturnStorageState8616(TerminalAxReturnLane8616.WORD, True)})
    assert evidence.proves_wide_return is True


def test_carry_dependent_dx_does_not_pair_with_a_later_ax_move() -> None:
    """`adc dx` depends on the AX it followed: an AX rewritten afterwards is no pair."""
    body = bytes.fromhex("034604135606b80100c3")  # add ax,[bp+4]; adc dx,[bp+6]; mov ax,1; ret

    evidence = _decoded_census_at(body, 0x1000, (0x0,))

    assert evidence.complete is True
    assert evidence.storage_states == frozenset({TerminalReturnStorageState8616(TerminalAxReturnLane8616.WORD, False)})
    assert evidence.proves_wide_return is False


def test_ax_writer_that_may_rewrite_dx_ends_the_pair() -> None:
    """`mul`, `div` and `xchg` write AX and may write DX: they end a DX written first."""
    for tail in ("f7e3", "f7f3", "92"):  # mul bx; div bx; xchg ax,dx
        body = bytes.fromhex("8b5606") + bytes.fromhex(tail) + bytes.fromhex("c3")

        evidence = _decoded_census_at(body, 0x1000, (0x0,))

        assert evidence.complete is True
        assert evidence.proves_wide_return is False
        assert consistent_terminal_return_storage_8616(evidence) is not TerminalReturnStorage8616.DX_AX


def test_instruction_between_the_moves_keeps_the_pair_unproven() -> None:
    """Only an epilogue form may sit between the two moves: `push bx` ends the DX."""
    body = bytes.fromhex("8b5606538b4604c3")  # mov dx,[bp+6]; push bx; mov ax,[bp+4]; ret

    evidence = _decoded_census_at(body, 0x1000, (0x0,))

    assert evidence.complete is True
    assert evidence.storage_states == frozenset({TerminalReturnStorageState8616(TerminalAxReturnLane8616.WORD, False)})
    assert evidence.proves_wide_return is False


def test_direct_jump_into_a_block_continues_at_that_instruction() -> None:
    """A jump to an instruction inside a block is followed; the block need not be split."""
    # mov dx,[bp+6]; mov ax,[bp+4]; jmp 0x1010; mov dx,[bp+0xa]; mov ax,[bp+8]; jmp 0x1006; ret
    body = bytes.fromhex("8b56068b4604eb088b560a8b4608ebf6c3")
    evidence = _decoded_census_at(body, 0x1000, (0x0, 0x8, 0x10))

    assert evidence.complete is True
    assert evidence.storage_states == frozenset({TerminalReturnStorageState8616(TerminalAxReturnLane8616.WORD, True)})
    assert evidence.proves_wide_return is True


def test_direct_jump_inside_an_instruction_is_a_failure() -> None:
    """A target that is no instruction boundary proves nothing and is counted."""
    # mov dx,[bp+6]; mov ax,[bp+4]; jmp 0x1001 (inside the first move); ret
    body = bytes.fromhex("8b56068b4604ebf9c3")
    evidence = _decoded_census_at(body, 0x1000, (0x0, 0x8))

    assert evidence.complete is False
    assert evidence.proves_wide_return is False
    assert evidence.failure_count == 1
