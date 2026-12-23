"""Sliced and unsliced comparison of one changed typed region, with the scope decided from the change itself.

Layer: Tooling/development harness.
Responsibility: find where two typed regions differ, slice forward from every
changed instruction through the temporaries, registers and effects it
reaches, and compare the two sides twice: on the observers the slice keeps
and on the whole contract. A changed effect keeps every event of its kind,
because a removed or added event moves the indices of the rest; a change
that does not align is sliced only when its effects name the scope, and
otherwise the whole contract decides. The two verdicts must agree, and a
witness of the sliced difference must reproduce under the whole contract; a
disagreement is a slicing defect and is reported, never resolved in favor of
the slice. The result names the boundaries that ran before the selected one
and were not checked: a difference is placed at the boundary it was found
at, not explained by a stage nobody observed.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

import z3

from inertia.ir.core import IRAddress, IRCondition, IRInstr, IRValue, MemSpace
from inertia.validation.symbolic_encoding import symbolic_storage_parent_8616
from inertia.validation.symbolic_obligation import ObligationResult8616, ObligationStatus8616, Z3SolverSession8616

from .check import compare_views_8616, paired_views_8616
from .fixtures import EncodedViews8616

__all__ = [
    "Boundary8616",
    "Slice8616",
    "SliceScope8616",
    "SlicedComparison8616",
    "observation_slice_8616",
    "sliced_comparison_8616",
]

_EVENT_KINDS_8616: dict[str, str] = {"STORE": "store", "LOAD": "load", "CALL": "call", "CJMP": "branch", "RET": "exit", "JMP": "exit"}
_EVENT_OBSERVERS_8616: tuple[str, ...] = ("load:", "store:", "call:", "branch:", "exit:")


class Boundary8616(StrEnum):
    """The boundaries a typed pair can be selected at, in the order the pipeline runs them."""

    FRONTEND = "frontend"
    ALIAS = "alias"
    WIDENING = "widening"
    STRUCTURING = "structuring"
    POSTPROCESS = "postprocess"


class SliceScope8616(StrEnum):
    """How the scope of one sliced comparison was decided."""

    REGISTERS = "registers"
    EFFECTS = "effects"
    UNALIGNED = "unaligned"


@dataclass(frozen=True, )
class Slice8616:
    """What one sliced comparison keeps: its scope, the changed instructions, the observers and the unchecked boundaries."""

    scope: SliceScope8616
    changed: tuple[int, ...]
    observers: tuple[str, ...]
    unchecked_before: tuple[Boundary8616, ...]


def _definition_8616(instruction: IRInstr) -> int | None:
    """Return the pinned temporary one instruction defines, or ``None``."""
    destination = instruction.dst
    if isinstance(destination, IRValue) and destination.space is MemSpace.TMP and destination.source_tmp is not None:
        return destination.source_tmp
    return None


def _reads_8616(value: object, found: set[int]) -> None:
    """Collect every pinned temporary one typed operand reads."""
    if isinstance(value, IRValue):
        if value.source_tmp is not None:
            found.add(value.source_tmp)
        if value.active_unary is not None:
            _reads_8616(value.active_unary.operand, found)
        if value.index is not None:
            _reads_8616(value.index, found)
    elif isinstance(value, IRAddress):
        for base in value.base_values:
            _reads_8616(base, found)
    elif isinstance(value, IRCondition):
        for argument in value.args:
            _reads_8616(argument, found)


def _operands_8616(instruction: IRInstr) -> set[int]:
    """Return the pinned temporaries one instruction reads."""
    found: set[int] = set()
    for argument in instruction.args:
        _reads_8616(argument, found)
    return found


def _register_write_8616(instruction: IRInstr) -> str | None:
    """Return the register one instruction writes, or ``None``."""
    destination = instruction.dst
    if isinstance(destination, IRValue) and destination.space is MemSpace.REG and destination.name is not None:
        return destination.name.lower()
    return None


def _changed_8616(source: Sequence[IRInstr], candidate: Sequence[IRInstr]) -> tuple[tuple[int, ...], bool]:
    """Return the changed source instructions and whether the two regions align instruction by instruction.

    Aligned regions differ where an instruction differs. Otherwise the
    regions are aligned by source address: every instruction at an address
    that one side lacks or lifts to different operations is changed.
    """
    aligned = len(source) == len(candidate) and all(own.addr == other.addr for own, other in zip(source, candidate, strict=True))
    if aligned:
        return tuple(index for index, (own, other) in enumerate(zip(source, candidate, strict=True)) if own != other), True
    own_operations = {address: [str(item.op) for item in source if item.addr == address] for address in {item.addr for item in source}}
    other_operations = {address: [str(item.op) for item in candidate if item.addr == address] for address in {item.addr for item in candidate}}
    changed_addresses = {address for address in own_operations.keys() | other_operations.keys() if own_operations.get(address) != other_operations.get(address)}
    return tuple(index for index, item in enumerate(source) if item.addr in changed_addresses), False


def _register_names_8616(instruction: IRInstr) -> set[str]:
    """Return the registers one instruction reads as register operands, whether directly or through a pinned read."""
    return {
        argument.name.lower() for argument in instruction.args
        if isinstance(argument, IRValue) and argument.space is MemSpace.REG and argument.name is not None
    }


def _parent_8616(name: str) -> str:
    """Return the storage a register view belongs to, or the name itself when the layout owner gives no parent."""
    return symbolic_storage_parent_8616(name) or name


def _reached_8616(source: Sequence[IRInstr], changed: frozenset[int]) -> tuple[set[str], tuple[str, ...]]:
    """Return the registers and the ordered events every changed instruction reaches in an aligned region.

    A definition depends on the change when it is changed itself or reads a
    dependent temporary or a dependent register; a register is dependent from
    its dependent write until its next write, and an effect that depends on
    the change keeps its own event.
    """
    tainted: set[int] = set()
    dependent_registers: set[str] = set()
    events: list[str] = []
    ordinals: dict[str, int] = {}
    for index, instruction in enumerate(source):
        kind = _EVENT_KINDS_8616.get(str(instruction.op))
        ordinal = None
        if kind is not None:
            ordinal = ordinals.get(kind, 0)
            ordinals[kind] = ordinal + 1
        named = {_parent_8616(name) for name in _register_names_8616(instruction)}
        dependent = index in changed or bool(_operands_8616(instruction) & tainted) or bool(named & dependent_registers)
        if kind is not None and dependent:
            assert ordinal is not None
            events.append(f"{kind}:{ordinal}:")
        written = _register_write_8616(instruction)
        if not dependent:
            if written is not None:
                dependent_registers.discard(_parent_8616(written))
            continue
        defined = _definition_8616(instruction)
        if defined is not None:
            tainted.add(defined)
        if written is not None:
            dependent_registers.add(_parent_8616(written))
    return dependent_registers, tuple(events)


def observation_slice_8616(
    source: Sequence[IRInstr], candidate: Sequence[IRInstr], contract: Sequence[str], *, stage: Boundary8616, contracts_changed: bool = False,
) -> Slice8616:
    """Slice forward from every changed instruction to the observers of ``contract`` it can reach.

    A changed effect keeps every event of the affected kinds, and a changed
    call contract keeps the call events: a removed or added event moves the
    indices of the events after it. A change that does not align and has no
    effect is not sliced; the whole contract decides.
    """
    order = tuple(Boundary8616)
    unchecked = order[:order.index(Boundary8616(stage))]

    def is_event(name: str) -> bool:
        """Return whether one contract name observes an ordered event rather than a register at the boundary."""
        return name.startswith(_EVENT_OBSERVERS_8616)

    if contracts_changed:
        # A changed external contract reaches the registers the callee answers with and every call event.
        return Slice8616(SliceScope8616.EFFECTS, (), tuple(name for name in contract if not is_event(name) or name.startswith("call:")), unchecked)
    changed, aligned = _changed_8616(source, candidate)
    if not changed:
        return Slice8616(SliceScope8616.REGISTERS if aligned else SliceScope8616.UNALIGNED, (), (), unchecked)
    if aligned:
        registers, events = _reached_8616(source, frozenset(changed))
        observers = tuple(name for name in contract if (not is_event(name) and _parent_8616(name) in registers) or any(name.startswith(event) for event in events))
        changed_operations = {str(source[index].op) for index in changed}
        return Slice8616(SliceScope8616.EFFECTS if changed_operations & _EVENT_KINDS_8616.keys() else SliceScope8616.REGISTERS, changed, observers, unchecked)
    # Unaligned regions are compared by source address: an effect at a changed address keeps every event of its kind and every register.
    addresses = {source[index].addr for index in changed}
    effects = sorted(_EVENT_KINDS_8616[operation] for operation in {str(item.op) for item in (*source, *candidate) if item.addr in addresses} if operation in _EVENT_KINDS_8616)
    if not effects:
        return Slice8616(SliceScope8616.UNALIGNED, changed, tuple(contract), unchecked)
    observers = tuple(name for name in contract if not is_event(name) or any(name.startswith(f"{kind}:") for kind in effects))
    return Slice8616(SliceScope8616.EFFECTS, changed, observers, unchecked)


@dataclass(frozen=True, )
class SlicedComparison8616:
    """One pair compared on its slice and on its whole contract."""

    slice: Slice8616
    sliced: ObligationResult8616
    unsliced: ObligationResult8616
    witness_valid: bool
    agree: bool
    solver_queries: int


def sliced_comparison_8616(
    source: tuple[IRInstr, ...], candidate: tuple[IRInstr, ...], views: EncodedViews8616, lost: EncodedViews8616, session: Z3SolverSession8616,
    premises: Sequence[tuple[str, z3.BoolRef]], *, stage: Boundary8616 = Boundary8616.WIDENING, contracts_changed: bool = False,
) -> SlicedComparison8616:
    """Compare one pair on its slice and on its whole contract and require the same verdict with an observable witness.

    The whole contract always decides. The slice is compared separately only
    where it is narrower, and a sliced counterexample is then checked under
    the whole contract with its inputs pinned: it must still be a
    counterexample.
    """
    contract = paired_views_8616(views, lost).observation_names()
    narrowed = observation_slice_8616(source, candidate, contract, stage=stage, contracts_changed=contracts_changed)
    start = len(session.queries)
    unsliced = compare_views_8616(views, lost, session, premises=premises)
    if set(narrowed.observers) >= set(contract):
        return SlicedComparison8616(narrowed, unsliced, unsliced, True, True, len(session.queries) - start)
    sliced = compare_views_8616(views, lost, session, narrowed.observers, premises=premises)
    valid = True
    if sliced.status is ObligationStatus8616.COUNTEREXAMPLE:
        # The sliced witness must be an observable difference of the whole contract, not an artifact of the narrower view.
        replayed = compare_views_8616(views, lost, session, None, dict(sliced.witness), premises)
        valid = replayed.status is ObligationStatus8616.COUNTEREXAMPLE
    return SlicedComparison8616(narrowed, sliced, unsliced, valid, sliced.status is unsliced.status and valid, len(session.queries) - start)
