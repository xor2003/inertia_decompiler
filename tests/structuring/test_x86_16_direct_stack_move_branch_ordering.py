"""Tests for conservative instruction ordering inside owned stack-move arms."""

from __future__ import annotations

from types import SimpleNamespace

import archinfo
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimStackVariable
from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from inertia.lowering.real_mode_linear import (
    DirectStackMoveFact8616,
    DirectStackMoveSourceKind8616,
)

from inertia.structuring.direct_stack_move_branches import (
    DirectStackMoveBranchArm8616,
    DirectStackMoveBranchFact8616,
    _assignment_matches_stack_move_fact_8616,
    _condition_branch_site_8616,
    _ordered_arm_insertion_index_8616,
    _site_suffix_owns_assignment_8616,
)


class _FakeCodegen:
    def __init__(self) -> None:
        self.project = SimpleNamespace(arch=archinfo.ArchX86())
        self._next_idx = 0

    def next_idx(self, _kind: str) -> int:
        self._next_idx += 1
        return self._next_idx
    def next_node_idx(self) -> int:
        return self.next_idx("")
    def next_ident(self, name: str) -> str:
        return name


def _fact() -> DirectStackMoveBranchFact8616:
    return DirectStackMoveBranchFact8616(
        move_ins_addr=0x10940,
        condition_ins_addr=0x10912,
        condition_producer_insn=0x1090E,
        arm=DirectStackMoveBranchArm8616.TAKEN,
        arm_start=0x10917,
        merge_addr=0x10943,
    )


def test_ordering_ignores_only_recursively_empty_statement_wrappers() -> None:
    codegen = _FakeCodegen()
    before = structured_c.CExpressionStatement(
        structured_c.CConstant(1, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
        tags={"ins_addr": 0x10937},
    )
    empty = structured_c.CStatements(
        [structured_c.CStatements([], codegen=codegen)],
        codegen=codegen,
    )

    assert _ordered_arm_insertion_index_8616((before, empty), SimpleNamespace(), _fact()) == 2


def test_ordering_refuses_untagged_nonempty_statement() -> None:
    codegen = _FakeCodegen()
    before = structured_c.CExpressionStatement(
        structured_c.CConstant(1, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
        tags={"ins_addr": 0x10937},
    )
    untagged = structured_c.CExpressionStatement(
        structured_c.CConstant(2, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )

    assert _ordered_arm_insertion_index_8616((before, untagged), SimpleNamespace(), _fact()) is None


def test_ordering_inserts_before_tagged_post_merge_statement() -> None:
    codegen = _FakeCodegen()
    before = structured_c.CExpressionStatement(
        structured_c.CConstant(1, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
        tags={"ins_addr": 0x10937},
    )
    after_merge = structured_c.CExpressionStatement(
        structured_c.CConstant(2, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
        tags={"ins_addr": 0x10949},
    )

    assert _ordered_arm_insertion_index_8616((before, after_merge), SimpleNamespace(), _fact()) == 1


def test_branch_site_accepts_cfg_tagged_pretest_loop_body() -> None:
    codegen = _FakeCodegen()
    condition = structured_c.CConstant(
        1,
        SimTypeShort(False),
        codegen=codegen,
        tags={"ins_addr": 0x10912},
    )
    body_statement = structured_c.CExpressionStatement(
        structured_c.CConstant(2, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
        tags={"ins_addr": 0x10937},
    )
    body = structured_c.CStatements([body_statement], codegen=codegen)
    loop = structured_c.CForLoop(None, condition, None, body, codegen=codegen)

    site = _condition_branch_site_8616(loop, SimpleNamespace(), _fact(), ())

    assert site is not None
    assert site.statements is body.statements
    assert site.start_index == 0
    assert site.bounded_owner


def _stack_cvar(codegen: _FakeCodegen, offset: int) -> structured_c.CVariable:
    """Build one typed BP-relative test variable."""
    return structured_c.CVariable(
        SimStackVariable(offset, 2, base="bp", name=f"local_{-offset:x}"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )


def _aggregate_branch_fact(move_addr: int) -> DirectStackMoveBranchFact8616:
    """Build one taken-arm fact for an indexed stack move."""
    return DirectStackMoveBranchFact8616(
        move_ins_addr=move_addr,
        condition_ins_addr=0x10602,
        condition_producer_insn=0x105FE,
        arm=DirectStackMoveBranchArm8616.TAKEN,
        arm_start=0x10607,
        merge_addr=0x10669,
    )


def test_branch_assignment_matches_indexed_stack_source() -> None:
    codegen = _FakeCodegen()
    assignment = structured_c.CAssignment(
        _stack_cvar(codegen, -114),
        structured_c.CIndexedVariable(
            _stack_cvar(codegen, -90),
            _stack_cvar(codegen, -118),
            codegen=codegen,
        ),
        codegen=codegen,
    )
    move = DirectStackMoveFact8616(
        -114,
        2,
        DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT,
        0x1061C,
        source_aggregate_base_offset=-90,
        source_index_offset=-118,
        source_access_width=2,
    )

    assert _assignment_matches_stack_move_fact_8616(
        codegen,
        assignment,
        _aggregate_branch_fact(0x1061C),
        move,
    )


def test_branch_assignment_matches_indexed_stack_destination() -> None:
    codegen = _FakeCodegen()
    assignment = structured_c.CAssignment(
        structured_c.CIndexedVariable(
            _stack_cvar(codegen, -90),
            _stack_cvar(codegen, -118),
            codegen=codegen,
        ),
        structured_c.CIndexedVariable(
            _stack_cvar(codegen, -90),
            _stack_cvar(codegen, -4),
            codegen=codegen,
        ),
        codegen=codegen,
    )
    move = DirectStackMoveFact8616(
        -90,
        2,
        DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT,
        0x1062C,
        source_aggregate_base_offset=-90,
        source_index_offset=-4,
        source_access_width=2,
        dst_index_stack_offset=-118,
    )

    assert _assignment_matches_stack_move_fact_8616(
        codegen,
        assignment,
        _aggregate_branch_fact(0x1062C),
        move,
    )


def test_branch_site_recognizes_nested_owned_assignment() -> None:
    codegen = _FakeCodegen()
    assignment = structured_c.CAssignment(
        _stack_cvar(codegen, -114),
        _stack_cvar(codegen, -90),
        codegen=codegen,
    )
    nested = structured_c.CStatements([assignment], codegen=codegen)
    statements = [structured_c.CStatements([], codegen=codegen), nested]
    site = SimpleNamespace(statements=statements, start_index=1)

    assert _site_suffix_owns_assignment_8616(site, assignment)


def _insn(address: int, size: int, mnemonic: str, target: int | None = None) -> SimpleNamespace:
    """Build one Capstone-like instruction; a target makes it a direct jump."""
    return SimpleNamespace(
        address=address,
        size=size,
        mnemonic=mnemonic,
        groups=(CS_GRP_JUMP,) if target is not None else (),
        operands=(SimpleNamespace(type=X86_OP_IMM, imm=target),) if target is not None else (),
    )


class _FakeFactory:
    """Decode a machine block at a node start up to the first control instruction."""

    def __init__(self, decoded: dict[int, tuple[SimpleNamespace, ...]]) -> None:
        self._decoded = decoded

    def block(self, address: int, **_options: object) -> SimpleNamespace:
        insns = self._decoded[address]
        return SimpleNamespace(
            addr=address,
            size=sum(insn.size for insn in insns),
            capstone=SimpleNamespace(
                insns=tuple(SimpleNamespace(insn=insn) for insn in insns)
            ),
        )


def _latch_at_top_loop(
    *,
    latch: int = 0x1ADF,
    back_edge: bool = True,
) -> tuple[SimpleNamespace, SimpleNamespace]:
    """Build the project and function of one latch-at-top loop (MSC 5.1 ``for``).

    ``inc row`` is the latch; ``cmp row, 3`` and ``jl 0x1aeb`` are the test; the
    arm starts at ``0x1aeb`` with a statement below the move and the move itself
    (``0x1af0``); ``jmp 0x1adf`` at ``0x1b4a`` is the back edge; ``0x1b50`` is
    the merge. A latch elsewhere does not reach the test block.
    """
    nodes: dict[int, tuple[SimpleNamespace, ...]] = {
        latch: (_insn(latch, 3, "inc"),),
        0x1AE2: (_insn(0x1AE2, 4, "cmp"), _insn(0x1AE6, 2, "jl", 0x1AEB)),
        0x1AE8: (_insn(0x1AE8, 3, "jmp", 0x1B50),),
        0x1AEB: (
            _insn(0x1AEB, 5, "mov"),
            _insn(0x1AF0, 5, "mov"),
            _insn(0x1AF5, 3, "jmp", 0x1AFB),
        ),
        0x1AFB: (_insn(0x1AFB, 4, "cmp"), _insn(0x1AFF, 2, "jl", 0x1B04)),
        0x1B01: (_insn(0x1B01, 3, "jmp", 0x1B4D),),
        0x1B04: (_insn(0x1B04, 3, "mov"), _insn(0x1B07, 3, "jmp", 0x1AF3)),
    }
    if back_edge:
        nodes[0x1B4A] = (_insn(0x1B4A, 3, "jmp", latch),)
    nodes[0x1B4D] = (_insn(0x1B4D, 3, "mov"),)
    nodes[0x1B50] = (_insn(0x1B50, 2, "mov"),)
    # The latch falls through the end of its node into the test block.
    decoded: dict[int, tuple[SimpleNamespace, ...]] = dict(nodes)
    if latch == 0x1ADF:
        decoded[0x1ADF] = (*nodes[0x1ADF], *nodes[0x1AE2])
    function = SimpleNamespace(
        blocks=tuple(
            SimpleNamespace(addr=address, size=sum(insn.size for insn in insns))
            for address, insns in nodes.items()
        )
    )
    return SimpleNamespace(factory=_FakeFactory(decoded)), function


def _latch_at_top_fact() -> DirectStackMoveBranchFact8616:
    """Build the taken-arm fact of the row test: the body holds the move ``0x1af0``."""
    return DirectStackMoveBranchFact8616(
        move_ins_addr=0x1AF0,
        condition_ins_addr=0x1AE6,
        condition_producer_insn=0x1AE2,
        arm=DirectStackMoveBranchArm8616.TAKEN,
        arm_start=0x1AEB,
        merge_addr=0x1B50,
    )


def _tagged_wrapper(codegen: _FakeCodegen, *ins_addrs: int) -> structured_c.CStatements:
    """Build one non-empty statement wrapper whose statements carry instruction tags."""
    return structured_c.CStatements(
        [
            structured_c.CExpressionStatement(
                structured_c.CConstant(1, SimTypeShort(False), codegen=codegen),
                codegen=codegen,
                tags={"ins_addr": ins_addr},
            )
            for ins_addr in ins_addrs
        ],
        codegen=codegen,
    )


def test_rotated_latch_after_the_arm_does_not_refuse_the_insertion() -> None:
    """The latch follows the whole body although its address precedes the arm."""
    codegen = _FakeCodegen()
    project, function = _latch_at_top_loop()
    empty = structured_c.CStatements([], codegen=codegen)

    index = _ordered_arm_insertion_index_8616(
        (empty, _tagged_wrapper(codegen, 0x1AFB), _tagged_wrapper(codegen, 0x1ADF)),
        project,
        _latch_at_top_fact(),
        function,
    )

    assert index == 1


def test_loop_test_evaluation_precedes_the_arm() -> None:
    """The test block's own statements run before every statement of the arm."""
    codegen = _FakeCodegen()
    project, function = _latch_at_top_loop()
    empty = structured_c.CStatements([], codegen=codegen)

    index = _ordered_arm_insertion_index_8616(
        (
            _tagged_wrapper(codegen, 0x1AE2, 0x1AE6),
            empty,
            _tagged_wrapper(codegen, 0x1AFB),
            _tagged_wrapper(codegen, 0x1ADF),
        ),
        project,
        _latch_at_top_fact(),
        function,
    )

    assert index == 2


def test_guarded_loop_body_accepts_its_own_test_statements() -> None:
    """A loop body that starts with its exit guard keeps the guard ahead of the arm."""
    codegen = _FakeCodegen()
    project, function = _latch_at_top_loop()

    index = _ordered_arm_insertion_index_8616(
        (
            _tagged_wrapper(codegen, 0x1AE2),
            _tagged_wrapper(codegen, 0x1AE6),
            _tagged_wrapper(codegen, 0x1AFB),
        ),
        project,
        _latch_at_top_fact(),
        function,
    )

    assert index == 2


def test_rotated_latch_before_an_arm_statement_caps_no_insertion() -> None:
    """A latch rendered ahead of an arm statement still follows the move."""
    codegen = _FakeCodegen()
    project, function = _latch_at_top_loop()

    index = _ordered_arm_insertion_index_8616(
        (_tagged_wrapper(codegen, 0x1ADF), _tagged_wrapper(codegen, 0x1AFB)),
        project,
        _latch_at_top_fact(),
        function,
    )

    assert index == 0


def test_lower_arm_statement_after_a_latch_is_refused() -> None:
    """A statement below the move that follows the latch leaves the order ambiguous."""
    codegen = _FakeCodegen()
    project, function = _latch_at_top_loop()

    index = _ordered_arm_insertion_index_8616(
        (_tagged_wrapper(codegen, 0x1ADF), _tagged_wrapper(codegen, 0x1AEB)),
        project,
        _latch_at_top_fact(),
        function,
    )

    assert index is None


def test_loop_test_evaluation_after_an_arm_statement_is_refused() -> None:
    """The test rendered after an arm statement is ambiguous, as any earlier statement."""
    codegen = _FakeCodegen()
    project, function = _latch_at_top_loop()

    index = _ordered_arm_insertion_index_8616(
        (_tagged_wrapper(codegen, 0x1AFB), _tagged_wrapper(codegen, 0x1AE2)),
        project,
        _latch_at_top_fact(),
        function,
    )

    assert index is None


def test_latch_without_a_back_edge_from_the_arm_is_refused() -> None:
    """Without the jump back from the arm the statement is not proven to be a latch."""
    codegen = _FakeCodegen()
    project, function = _latch_at_top_loop(back_edge=False)
    empty = structured_c.CStatements([], codegen=codegen)

    index = _ordered_arm_insertion_index_8616(
        (empty, _tagged_wrapper(codegen, 0x1AFB), _tagged_wrapper(codegen, 0x1ADF)),
        project,
        _latch_at_top_fact(),
        function,
    )

    assert index is None


def test_statement_below_the_arm_not_leading_into_the_test_is_refused() -> None:
    """A re-entered statement that does not flow into the test block keeps the refusal."""
    codegen = _FakeCodegen()
    project, function = _latch_at_top_loop(latch=0x1AD0)
    empty = structured_c.CStatements([], codegen=codegen)

    index = _ordered_arm_insertion_index_8616(
        (empty, _tagged_wrapper(codegen, 0x1AFB), _tagged_wrapper(codegen, 0x1AD0)),
        project,
        _latch_at_top_fact(),
        function,
    )

    assert index is None


def test_loop_body_roles_need_the_block_inventory() -> None:
    """Without the function's blocks a statement below the arm stays unproven."""
    codegen = _FakeCodegen()
    project, _function = _latch_at_top_loop()
    empty = structured_c.CStatements([], codegen=codegen)

    index = _ordered_arm_insertion_index_8616(
        (empty, _tagged_wrapper(codegen, 0x1AFB), _tagged_wrapper(codegen, 0x1ADF)),
        project,
        _latch_at_top_fact(),
    )

    assert index is None
