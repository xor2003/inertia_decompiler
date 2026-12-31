"""Layer: frontend.
Responsibility: carry a closed conditional native table into private pre-SSA Clinic control.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

import networkx as nx
from angr import ailment
from angr.codenode import BlockNode

from inertia.ir.declared_switch_dispatch import SwitchAssessment8616, assess_declared_switch_8616
from inertia.ir.invocation_indirect_target import DeclaredEntryIndirectTarget8616
from inertia.ir.scoped_indirect_target_view import ScopedIndirectTargetView8616
from inertia.pipeline.errors import PipelineHardError

if TYPE_CHECKING:
    from collections.abc import Callable

    from angr import Project

    from inertia.ir.entry_jump_domain import AdmittedTerminalJump8616
    from inertia.ir.scoped_function_ir_view import ScopedFunctionCFGProjection8616

    from .frontend_function_boundary import _RecoveredBlock8616


def clinic_switch_8616(view: object, projection: ScopedFunctionCFGProjection8616) -> SwitchAssessment8616 | None:
    """Require the observed invocation as a restriction of the entire guarded graph."""
    if type(view) is not ScopedIndirectTargetView8616 or type(view.discovery) is not DeclaredEntryIndirectTarget8616:
        return None
    discovery = view.discovery
    scope = view.invocation_scope
    proof = assess_declared_switch_8616(
        view.project, discovery.admission, boot=scope.boot, boot_recompute=scope.boot_recompute, abstract_guard=True,
    )
    graph = proof.graph
    guard = proof.guard
    if proof.failure is not None or graph is None or guard is None or graph.pending_relative:
        return None
    if (graph.head != view.boundary.addr or guard.dispatch_addr != discovery.block_addr
            or guard.instruction_addr != discovery.instruction_addr or discovery.target not in proof.targets):
        return None
    if (len(proof.dispatch_keys) != len(proof.targets) or len(set(proof.targets)) < 2):
        return None
    sizes = dict(graph.block_sizes)
    successors = dict(graph.successors)
    # The prefix proof covers first arrival only. Exclude bypasses and re-entry.
    control = nx.DiGraph(successors)
    if (set(control.predecessors(guard.dispatch_addr)) != {guard.guard_addr}
            or not nx.is_directed_acyclic_graph(control)):
        return None
    blocks = cast("tuple[_RecoveredBlock8616, ...]", view.boundary.blocks)
    if any(sizes.get(block.addr) != block.size for block in blocks):
        return None
    for addr, targets in projection.successors.items():
        expected = (discovery.target,) if addr == guard.dispatch_addr else successors.get(addr)
        if expected is None or set(targets) != set(expected):
            return None
    applied = cast("tuple[AdmittedTerminalJump8616, ...]", projection.applied)
    if not set(graph.bound_relative).issubset((item.block_addr, item.target) for item in applied):
        return None
    return proof


def verified_switch_edges_8616(
    view: object, projection: ScopedFunctionCFGProjection8616, proof: SwitchAssessment8616,
) -> dict[int, tuple[int, ...]]:
    """Authenticate even arms outside the selected invocation before publication."""
    if proof.graph is None or proof != clinic_switch_8616(view, projection):
        raise PipelineHardError("Clinic switch proof changed", layer="frontend")
    return dict(proof.graph.successors)


def expand_clinic_switch_8616(
    proof: SwitchAssessment8616 | None, graph: nx.DiGraph, blocks: object,
    project: object, next_atom: Callable[[], int],
) -> None:
    """Replace only the privately bound terminal, retaining all effects before the jump."""
    if proof is None:
        return
    converted = cast("dict[tuple[int, int], ailment.Block]", blocks)
    guard = proof.guard
    if guard is None or proof.graph is None:
        raise PipelineHardError("Missing guarded switch control", layer="frontend")
    if any(key not in converted for key in proof.graph.block_sizes):
        raise PipelineHardError("Incomplete Clinic switch conversion", layer="frontend")
    nodes = {node.addr: node for node in graph.nodes}
    source = nodes[guard.dispatch_addr]
    dispatch = converted[source.addr, source.size]
    jump = dispatch.statements[-1]
    offset, width = cast("Project", project).arch.registers[guard.table_index.value]
    if width != 2 or not isinstance(jump, ailment.Stmt.Jump) or jump.target.bits != 32:
        raise PipelineHardError("Invalid switch terminal width", layer="frontend")
    tags = dict(jump.tags)
    graph.remove_edges_from(list(graph.out_edges(source)))
    block = dispatch
    # AIL-only labels above the highest real-mode linear address. Never lifted or installed in the KB.
    label = 0x110000
    last = len(proof.targets) - 1
    while last and proof.targets[last - 1] == proof.targets[last]:
        last -= 1
    for index, key in enumerate(proof.dispatch_keys[:last]):
        taken = nodes[proof.targets[index]]
        if index + 1 == last:
            other = nodes[proof.targets[-1]]
        else:
            if label in nodes:
                raise PipelineHardError("Switch AIL label collision", layer="frontend")
            other = BlockNode(label, 0)
            label += 1
        reg = ailment.Expr.Register(next_atom(), offset, 16, **tags)
        word = ailment.Expr.Const(next_atom(), key, 16, **tags)
        test = ailment.Expr.BinaryOp(next_atom(), "CmpEQ", [reg, word], False, **tags)
        branch = ailment.Stmt.ConditionalJump(
            jump.idx, test, ailment.Expr.Const(next_atom(), taken.addr, 32),
            ailment.Expr.Const(next_atom(), other.addr, 32), **tags,
        )
        block.statements = [*block.statements[:-1], branch]
        graph.add_edge(source, taken, type="transition")
        graph.add_edge(source, other, type="transition")
        if other.addr not in nodes:
            source = other
            block = ailment.Block(source.addr, 0, statements=[])
            converted[source.addr, 0] = block
