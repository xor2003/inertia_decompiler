"""Layer: Structuring.
Responsibility: materialize complete, storage-bound DS word comparisons.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol, cast

from angr.analyses.decompiler.structured_codegen.c import CBinaryOp, CConstant, CExpression, CVariable
from angr.sim_type import SimTypeShort
from archinfo import Arch

from inertia.frontend.x86_16.frontend_indexed_comparison import (
    IndexedComparisonRefusal8616,
    decode_indexed_word_comparison_8616,
)
from inertia.ir.core import IRBinaryValue, IRValue, MemSpace
from inertia.lowering.semantic_cast import CSemanticCast8616
from inertia.lowering.stack_value_projection import project_pointer_storage_value_8616
from inertia.lowering.stack_variable_coordinates import stack_cvar_for_machine_bp_value_range_8616
from inertia.structuring.condition_lowering import (
    condition_segment_access_tags_8616,
    materialize_indexed_segmented_condition_value_8616,
)


@dataclass(frozen=True)
class IndexedComparisonStats8616:
    """One site can produce only a complete pair of bound operands or a refusal."""

    producer: int
    branch: int
    refusal: IndexedComparisonRefusal8616 | None
    classified_fact_count: int
    materialized_count: int
    raw_fact_count: int = 1

    def __post_init__(self) -> None:
        """Fail on dropped classified facts or output without a proof."""
        if self.classified_fact_count != self.materialized_count:
            raise ValueError(f"indexed comparison evidence mismatch at {self.producer:#x}")
        if self.failure_count + self.materialized_count != self.raw_fact_count:
            raise ValueError(f"unaccounted indexed comparison at {self.producer:#x}")

    @property
    def normalized_fact_count(self) -> int:
        """Count a decoded pair even if its stack bindings are missing."""
        return int(self.refusal in (None, IndexedComparisonRefusal8616.STORAGE))

    @property
    def failure_count(self) -> int:
        """Retain missing dependencies as refusals."""
        return int(self.refusal is not None)


class _Project(Protocol):
    """Architecture available on the angr project."""

    arch: Arch


class _Codegen(Protocol):
    """Codegen dependencies for the structured condition projection."""

    project: _Project
    _inertia_indexed_word_comparisons_8616: dict[int, IndexedComparisonStats8616]


def _word(codegen: _Codegen, expression: CExpression, signed: bool) -> CSemanticCast8616:
    """Keep the guest conversion visible even with cosmetic casts disabled."""
    word = SimTypeShort(signed=False).with_arch(codegen.project.arch)
    destination = SimTypeShort(signed=signed).with_arch(codegen.project.arch)
    return CSemanticCast8616(word, destination, expression, codegen=codegen)


def _scalar(codegen: _Codegen, value: IRValue | IRBinaryValue) -> CExpression | None:
    """Resolve only exact machine BP bindings and preserve guest pointer bits."""
    if isinstance(value, IRBinaryValue):
        if not isinstance(value.op, str):
            return None
        operator = {"add": "Add", "shl": "Shl"}.get(value.op)
        left = _scalar(codegen, value.lhs)
        right = _scalar(codegen, value.rhs)
        if operator is None or left is None or right is None:
            return None
        if operator == "Shl":
            left = _word(codegen, left, False)
        return CBinaryOp(operator, left, right, codegen=codegen)
    if value.space is MemSpace.CONST and value.const is not None:
        return CConstant(value.const, SimTypeShort(signed=False), codegen=codegen)
    if value.space is not MemSpace.SS or value.name != "bp" or value.size != 2:
        return None
    bound = stack_cvar_for_machine_bp_value_range_8616(codegen, value.offset, 2)
    if not isinstance(bound, CVariable):
        return None
    return project_pointer_storage_value_8616(codegen, bound, 2)


def _operand(codegen: _Codegen, value: IRValue | IRBinaryValue, segment: CExpression) -> CExpression | None:
    """Project a signed or unsigned peer independently of DS offset arithmetic."""
    if isinstance(value, IRValue) and value.space is MemSpace.DS:
        load = materialize_indexed_segmented_condition_value_8616(
            value, segment, codegen, lambda term: _scalar(codegen, term),
            lambda operand, helper: cast(dict[str, object], condition_segment_access_tags_8616(operand, helper)),
        )
        if load is not None:
            load.args[1] = _word(codegen, load.args[1], False)
        return load
    return _scalar(codegen, value)


def materialize_indexed_word_comparison_8616(
    codegen: _Codegen, instructions: Sequence[object], branch_index: int, producer: int,
    block_addr: int, branch_addr: int, segment: CExpression | None,
) -> tuple[CExpression, CExpression] | None:
    """Refuse the entire guard when either operand lacks a storage binding."""
    evidence = decode_indexed_word_comparison_8616(instructions, branch_index, producer, block_addr)
    condition = evidence.condition
    refusal = evidence.refusal
    result = None
    classified = 0
    if condition is not None:
        refusal = IndexedComparisonRefusal8616.STORAGE
        if segment is not None and condition.src_insn == branch_addr and condition.rhs is not None:
            lhs = _operand(codegen, condition.lhs, segment)
            rhs = _operand(codegen, condition.rhs, segment)
            if lhs is not None and rhs is not None:
                classified = 1
                result = (_word(codegen, lhs, condition.is_signed), _word(codegen, rhs, condition.is_signed))
                refusal = None
    stats = IndexedComparisonStats8616(producer, branch_addr, refusal, classified, int(result is not None))
    # Each visit to the same branch replaces its earlier evidence.
    try:
        sites = codegen._inertia_indexed_word_comparisons_8616
    except AttributeError:
        sites = {}
        codegen._inertia_indexed_word_comparisons_8616 = sites
    sites[branch_addr] = stats
    return result
