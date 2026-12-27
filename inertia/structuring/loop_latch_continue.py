"""Recover jumps to operations before a posttest loop guard.

Layer: Structuring.
Responsibility: distinguish a native jump to a shared final assignment
from a C continue that transfers control directly to the loop condition.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, cast

from angr.analyses.decompiler.structured_codegen.c import (
    CITE,
    CAssignment,
    CBinaryOp,
    CContinue,
    CDoWhileLoop,
    CExpression,
    CIfElse,
    CStatements,
    CVariable,
)
from angr.sim_variable import SimRegisterVariable
from capstone.x86_const import X86_OP_IMM

from inertia.ir.condition_ir import ConditionIR
from inertia.ir.core import IRValue, MemSpace
from inertia.semantics.callsite_register_instruction_facts import DecodedInstructionFactSurface8616

from .condition_register_expression import condition_register_inventory_8616
from .loop_condition_identity import statement_branch_condition_8616


class _Codegen(Protocol):
    """angr code generator associated with this function."""

    project: object


class LatchContinueVerdict8616(StrEnum):
    """Evidence boundary reached for a jump immediately before an update."""

    UNBOUND = "unbound"
    CONFLICTING_EDGES = "conflicting_edges"
    CONFLICTING_PREDICATE = "conflicting_predicate"
    UNPROVEN_JUMP = "unproven_jump"
    PROVEN = "proven"


@dataclass(frozen=True)
class LatchContinueEvidence8616:
    """One branch, the decoded jump site and its candidate in-body destination."""

    branch: int | None
    jump: int | None
    assignment: int | None
    verdict: LatchContinueVerdict8616
    materialized: bool = False


@dataclass(frozen=True)
class LatchContinueStats8616:
    """Account for every candidate, including retained unproved transfers."""

    evidence: tuple[LatchContinueEvidence8616, ...] = ()

    @property
    def raw_fact_count(self) -> int:
        """Count candidate transfers."""
        return len(self.evidence)

    @property
    def normalized_fact_count(self) -> int:
        """Count candidates with complete statement coordinates."""
        return sum(item.verdict is not LatchContinueVerdict8616.UNBOUND for item in self.evidence)

    @property
    def classified_fact_count(self) -> int:
        """Classification occurs only when both the CFG and decoded jump agree."""
        return sum(item.verdict is LatchContinueVerdict8616.PROVEN for item in self.evidence)

    @property
    def materialized_count(self) -> int:
        """Count the transfers whose arms now reach their proven target."""
        return sum(item.materialized for item in self.evidence)

    @property
    def failure_count(self) -> int:
        """Count candidates preserved because ownership or the transfer was unproved."""
        return self.raw_fact_count - self.materialized_count


def _direct_jump_8616(codegen: object, header: int, site: int, target: int) -> bool:
    """Check one complete, direct, jump-only block and its native predecessor edge."""
    inventory = condition_register_inventory_8616(cast(_Codegen, codegen).project, codegen)
    if inventory is None or not inventory.complete:
        return False
    jumps = [block for block in inventory.blocks if block.block_addr == site]
    targets = [block for block in inventory.blocks if block.block_addr == target]
    if len(jumps) != 1 or len(targets) != 1 or site not in cast(tuple[int, ...], targets[0].predecessors):
        return False
    if header not in cast(tuple[int, ...], jumps[0].predecessors):
        return False
    instructions = cast(tuple[DecodedInstructionFactSurface8616, ...], jumps[0].instructions)
    if len(instructions) != 1:
        return False
    jump = instructions[0]
    if jump.address != site or jump.mnemonic != "jmp":
        return False
    operands = jump.insn.operands
    return len(operands) == 1 and operands[0].type == X86_OP_IMM and operands[0].imm == target


def _single_statement_8616(body: object) -> object:
    """An angr sequence can group a single statement without adding an operation."""
    if isinstance(body, CStatements) and len(body.statements) == 1:
        body = body.statements[0]
    return body


def _sole_continue_8616(body: object) -> CContinue | None:
    """Preserve arms that also execute other statements."""
    statement = _single_statement_8616(body)
    return statement if isinstance(statement, CContinue) else None


def _same_register_8616(expression: object, operand: object) -> bool:
    """Require the same architectural register lane, including its full width."""
    if not isinstance(expression, CVariable) or not isinstance(expression.variable, SimRegisterVariable):
        return False
    return (
        isinstance(operand, IRValue) and operand.space is MemSpace.REG
        and operand.offset == expression.variable.reg and operand.size == expression.variable.size
    )


def _arm_target_8616(predicate: CExpression, branch: ConditionIR, then_arm: bool) -> int | None:
    """Orient the then or else arm only for a proved register equality comparison."""
    # The Boolean ITE materializer imports the loop pipeline for inversion.
    from .boolean_condition_ites import _constant_integer_8616, _unwrap_logical_not_chain_8616

    core, negations = _unwrap_logical_not_chain_8616(predicate)
    if isinstance(core, CITE):
        outcomes = _constant_integer_8616(core.iftrue), _constant_integer_8616(core.iffalse)
        if outcomes not in {(0, 1), (1, 0)}:
            return None
        negations += int(outcomes == (0, 1))
        core = core.cond
    if not isinstance(core, CBinaryOp) or core.op not in {"CmpEQ", "CmpNE"}:
        return None
    if branch.op not in {"eq", "ne"}:
        return None
    if not _same_register_8616(core.lhs, branch.lhs) or not _same_register_8616(core.rhs, branch.rhs):
        return None
    direct = (core.op == "CmpEQ") == (branch.op == "eq")
    taken = (then_arm == direct) != bool(negations % 2)
    return branch.taken_target if taken else branch.fallthrough_target


def _matching_edges_8616(
    loop: CDoWhileLoop, header: int, jump: int, update: int,
    conditions: Mapping[tuple[int, int], Sequence[ConditionIR]],
    successors: Mapping[int, tuple[int, ...]],
) -> bool:
    """Require the exact header branch, redirect and owned latch in this loop."""
    guard_tags = loop.condition.tags or {}
    guard = guard_tags.get("ins_addr")
    if not isinstance(guard, int) or guard_tags.get("inertia_typed_loop_condition_key_8616") != (guard, update):
        return False
    latch = statement_branch_condition_8616(guard, conditions, successors)
    return (
        latch is not None and latch.block_addr == update
        and header == (loop.tags or {}).get("ins_addr")
        and header in successors[update]
        and successors.get(jump) == (update,)
    )


def _latch_arm_8616(loop: CDoWhileLoop) -> tuple[CIfElse, CAssignment, CContinue, bool] | None:
    """Find a lone continue in exactly one arm immediately before the latch."""
    body = loop.body
    if not isinstance(body, CStatements) or len(body.statements) < 2:
        return None
    branch, group = body.statements[-2:]
    update = _single_statement_8616(group)
    if not isinstance(branch, CIfElse) or not isinstance(update, CAssignment):
        return None
    if len(branch.condition_and_nodes) != 1 or branch.else_node is None:
        return None
    _, then_arm = branch.condition_and_nodes[0]
    first, second = _sole_continue_8616(then_arm), _sole_continue_8616(branch.else_node)
    if (first is None) == (second is None):
        return None
    return branch, update, cast(CContinue, first if first is not None else second), first is not None


def materialize_latch_continue_8616(
    loop: CDoWhileLoop, codegen: object,
    conditions: Mapping[tuple[int, int], Sequence[ConditionIR]],
    successors: Mapping[int, tuple[int, ...]],
) -> LatchContinueEvidence8616 | None:
    """Fall through into a shared assignment only when the native branch jumps to it."""
    arm = _latch_arm_8616(loop)
    if arm is None:
        return None
    branch, update, transfer, then_arm = arm
    predicate, _ = branch.condition_and_nodes[0]
    site = (branch.tags or {}).get("ins_addr")
    jump = (transfer.tags or {}).get("ins_addr")
    target = (update.tags or {}).get("ins_addr")
    if not isinstance(site, int) or not isinstance(jump, int) or not isinstance(target, int):
        return LatchContinueEvidence8616(site, jump, target, LatchContinueVerdict8616.UNBOUND)
    fact = statement_branch_condition_8616(site, conditions, successors)
    if fact is None or not isinstance(fact.block_addr, int):
        return LatchContinueEvidence8616(site, jump, target, LatchContinueVerdict8616.CONFLICTING_EDGES)
    header = fact.block_addr
    if (predicate.tags or {}).get("ins_addr") != site or _arm_target_8616(predicate, fact, then_arm) != jump:
        return LatchContinueEvidence8616(site, jump, target, LatchContinueVerdict8616.CONFLICTING_PREDICATE)
    if (update.tags or {}).get("vex_block_addr") != target or not _matching_edges_8616(
        loop, header, jump, target, conditions, successors,
    ):
        return LatchContinueEvidence8616(site, jump, target, LatchContinueVerdict8616.CONFLICTING_EDGES)
    if not _direct_jump_8616(codegen, header, jump, target):
        return LatchContinueEvidence8616(site, jump, target, LatchContinueVerdict8616.UNPROVEN_JUMP)

    # Preserve the condition and the opposite arm. The next statement is
    # already the exact native destination and must be executed just once.
    if then_arm:
        branch.condition_and_nodes = [(predicate, CStatements([], codegen=codegen))]
    else:
        branch.else_node = None
    return LatchContinueEvidence8616(site, jump, target, LatchContinueVerdict8616.PROVEN, materialized=True)
