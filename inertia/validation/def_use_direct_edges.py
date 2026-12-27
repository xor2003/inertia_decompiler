"""Plan exact forward data flow across direct jumps in structured C.

Layer: Validation.
Responsibility: identify statement occurrences and their executable edges
before checking reads. A backward jump in the text can be acyclic when it
targets a sibling arm. No rendered label names or machine-level definitions
participate in this plan.

Owns canonical equivalence checking and validation diagnostics.
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import StrEnum
from graphlib import CycleError, TopologicalSorter

from angr.analyses.decompiler.structured_codegen.c import (
    CBreak,
    CContinue,
    CDoWhileLoop,
    CForLoop,
    CGoto,
    CIfElse,
    CLabel,
    CReturn,
    CStatements,
    CSwitchCase,
    CWhileLoop,
)


class DirectFlowStatus8616(StrEnum):
    """Distinguish a usable schedule from unsupported control or missing targets."""

    ORDERED = "ordered"
    STRUCTURED = "structured"
    COMPLEX_CONTROL = "complex_control"
    BAD_LABEL = "bad_label"
    DUPLICATE_LABEL = "duplicate_label"
    UNRESOLVED_JUMP = "unresolved_jump"
    CYCLIC = "cyclic"


@dataclass(frozen=True)
class DirectFlowStep8616:
    """One occurrence with either a normal successor or two predicate exits."""

    node: object
    context: str
    successor: int | None
    predicate: bool = False
    alternative: int | None = None


@dataclass(frozen=True)
class DirectFlowPlan8616:
    """An acyclic schedule, or the precise reason to retain structured checking."""

    status: DirectFlowStatus8616
    context: str = "root"
    entry: int | None = None
    steps: tuple[DirectFlowStep8616, ...] = ()
    order: tuple[int, ...] = ()


def _direct_key_8616(address: object, index: object) -> tuple[int, int | None] | None:
    """Retain the same pair angr uses to bind a goto to a concrete label."""
    if not isinstance(address, int) or isinstance(address, bool):
        return None
    if index is not None and (not isinstance(index, int) or isinstance(index, bool)):
        return None
    return address, index


def _jump_regions_8616(node: object, regions: set[int]) -> bool:
    """Keep ordinary structured subtrees atomic, including guarded definitions."""
    if isinstance(node, (CGoto, CLabel)):
        return True
    if isinstance(node, (CBreak, CContinue, CWhileLoop, CDoWhileLoop, CForLoop, CSwitchCase)):
        return True
    if isinstance(node, CStatements):
        children = node.statements
    elif isinstance(node, CIfElse):
        children = [arm for _, arm in node.condition_and_nodes] + [node.else_node]
    else:
        return False
    contains = False
    for child in children:
        if _jump_regions_8616(child, regions):
            contains = True
    if contains:
        regions.add(id(node))
    return contains


@dataclass
class _DirectFlowBuilder8616:
    """Compile continuations before resolving jumps to their exact occurrences."""

    regions: set[int]
    steps: list[DirectFlowStep8616] = field(default_factory=list)
    labels: dict[tuple[int, int | None], int] = field(default_factory=dict)
    jumps: list[int] = field(default_factory=list)
    refusal: DirectFlowPlan8616 | None = None

    def _append(self, step: DirectFlowStep8616) -> int:
        """Allocate by occurrence, including repeated Python statement objects."""
        position = len(self.steps)
        self.steps.append(step)
        return position

    def _register(self, label: CLabel, context: str, position: int) -> None:
        """Reject ambiguous and untagged labels before interpreting any read."""
        key = _direct_key_8616(label.tags.get("ins_addr"), label.tags.get("block_idx"))
        if key is None:
            self.refusal = DirectFlowPlan8616(DirectFlowStatus8616.BAD_LABEL, context)
        elif key in self.labels:
            self.refusal = DirectFlowPlan8616(DirectFlowStatus8616.DUPLICATE_LABEL, context)
        else:
            self.labels[key] = position

    def _conditional(self, node: CIfElse, context: str, after: int | None) -> int | None:
        """A false test runs the following predicate, never its true body."""
        alternate = self.emit(node.else_node, f"{context}.else", after)
        for index in reversed(range(len(node.condition_and_nodes))):
            test, arm = node.condition_and_nodes[index]
            prefix = f"{context}.if{index}"
            target = self.emit(arm, f"{prefix}.body", after)
            alternate = self._append(DirectFlowStep8616(
                test, f"{prefix}.condition", target, predicate=True, alternative=alternate,
            ))
        return alternate

    def emit(self, node: object, context: str, after: int | None) -> int | None:
        """Return a fragment entry, with the inherited normal continuation."""
        if node is None or self.refusal is not None:
            return after
        if isinstance(node, CStatements) and id(node) in self.regions:
            for index in reversed(range(len(node.statements))):
                after = self.emit(node.statements[index], f"{context}.stmt{index}", after)
            return after
        if isinstance(node, CIfElse) and id(node) in self.regions:
            return self._conditional(node, context, after)
        position = self._append(DirectFlowStep8616(node, context, None if isinstance(node, CReturn) else after))
        if isinstance(node, CLabel):
            self._register(node, context, position)
        elif isinstance(node, CGoto):
            self.jumps.append(position)
        elif isinstance(node, (CBreak, CContinue, CWhileLoop, CDoWhileLoop, CForLoop, CSwitchCase)):
            self.refusal = DirectFlowPlan8616(DirectFlowStatus8616.COMPLEX_CONTROL, context)
        return position

    def _resolve(self, position: int) -> bool:
        """Require the exact label also selected by the emitted jump's codegen."""
        step = self.steps[position]
        jump = step.node
        assert isinstance(jump, CGoto)
        key = _direct_key_8616(jump.target, jump.target_idx)
        if key is None or key not in self.labels:
            return False
        destination = self.labels[key]
        # Dynamic angr codegen boundary: detached fragments may lack the label registry.
        mapping = getattr(jump.codegen, "map_addr_to_label", None)
        if mapping is None or mapping.get(key) is not self.steps[destination].node:
            return False
        self.steps[position] = replace(step, successor=destination)
        return True

    def finish(self, entry: int | None) -> DirectFlowPlan8616:
        """Resolve every transfer and reject cycles before evaluating the AST."""
        if self.refusal is not None:
            return self.refusal
        if not self.jumps:
            return DirectFlowPlan8616(DirectFlowStatus8616.STRUCTURED)
        for position in self.jumps:
            if not self._resolve(position):
                return DirectFlowPlan8616(DirectFlowStatus8616.UNRESOLVED_JUMP, self.steps[position].context)
        graph: TopologicalSorter[int] = TopologicalSorter()
        for position, step in enumerate(self.steps):
            graph.add(position)
            for target in (step.successor, step.alternative):
                if target is not None:
                    graph.add(target, position)
        try:
            order = tuple(graph.static_order())
        except CycleError as error:
            return DirectFlowPlan8616(DirectFlowStatus8616.CYCLIC, self.steps[error.args[1][0]].context)
        return DirectFlowPlan8616(
            DirectFlowStatus8616.ORDERED, entry=entry, steps=tuple(self.steps), order=order,
        )


def direct_flow_plan_8616(root: object) -> DirectFlowPlan8616:
    """Order executable statement occurrences only for exact, acyclic jumps."""
    regions: set[int] = set()
    if not _jump_regions_8616(root, regions):
        return DirectFlowPlan8616(DirectFlowStatus8616.STRUCTURED)
    builder = _DirectFlowBuilder8616(regions)
    entry = builder.emit(root, "root", None)
    return builder.finish(entry)
