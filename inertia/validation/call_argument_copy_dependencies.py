"""Trace stack input dependencies through current structured call copies.

Layer: Validation.
Responsibility: follow live, straight-line argument copies back to their
stack input. A copied byte is admissible only at its native PUSH origin.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from angr.analyses.decompiler.structured_codegen import c
from angr.sim_variable import SimRegisterVariable, SimStackVariable, SimTemporaryVariable

from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.lowering.call_stack_input_contracts import call_stack_argument_is_stable_8616


def _direct_child_8616(statement: object) -> object:
    """Follow only expression wrappers with a single evaluated child."""
    if isinstance(statement, c.CExpressionStatement):
        return statement.expr
    if isinstance(statement, c.CAssignment) and isinstance(statement.lhs, c.CVariable):
        return statement.rhs
    return statement


def _call_prefix_8616(statement: object, call: c.CFunctionCall) -> tuple[object, ...] | None:
    """Extract the straight-line prefix inside the call's expression wrapper."""
    child = _direct_child_8616(statement)
    if child is call:
        return ()
    if not isinstance(child, c.CMultiStatementExpression):
        return None
    statements = child.stmts.statements
    for index, inner in enumerate(statements):
        if _direct_child_8616(inner) is call:
            return tuple(statements[:index])
    if child.expr is call:
        return tuple(statements)
    return None


def _unique_call_prefix_8616(root: object, call: c.CFunctionCall) -> tuple[object, ...] | None:
    """Require one lexical owner and keep preceding siblings in evaluation order."""
    nodes = tuple(_iter_c_nodes_deep_8616(root))
    inner = {id(node.stmts) for node in nodes if isinstance(node, c.CMultiStatementExpression)}
    owners = []
    for owner in nodes:
        if not isinstance(owner, c.CStatements) or id(owner) in inner:
            continue
        for index, statement in enumerate(owner.statements):
            prefix = _call_prefix_8616(statement, call)
            if prefix is not None:
                owners.append(tuple(owner.statements[:index]) + prefix)
    return owners[0] if len(owners) == 1 else None


@dataclass(frozen=True)
class _Storage8616:
    """One non-indirect typed storage extent in a structured-C function."""

    kind: type
    region: int | None
    start: int
    size: int

    def overlaps(self, other: _Storage8616) -> bool:
        """Check physical overlap within one storage namespace."""
        return (self.kind is other.kind and self.region == other.region
                and self.start < other.start + other.size and other.start < self.start + self.size)


def _variable_storage_8616(variable: object) -> _Storage8616 | None:
    """Project the storage class that the structured renderer consumes."""
    if isinstance(variable, SimStackVariable) and variable.base == "bp":
        return _Storage8616(SimStackVariable, variable.region, variable.offset, variable.size)
    if isinstance(variable, SimRegisterVariable):
        return _Storage8616(SimRegisterVariable, variable.region, variable.reg, variable.size)
    if isinstance(variable, SimTemporaryVariable):
        return _Storage8616(SimTemporaryVariable, variable.region, variable.tmp_id, 1)
    return None


def _storage_8616(node: c.CVariable) -> _Storage8616 | None:
    """Require the rendered and native variable to agree on storage."""
    storage = _variable_storage_8616(node.variable)
    unified = node.unified_variable
    if unified is not None and _variable_storage_8616(unified) != storage:
        return None
    return storage


@dataclass(frozen=True)
class _CopyDependencies8616:
    """Typed source offsets and machine PUSH sites reached by one value."""

    offsets: frozenset[int] = frozenset()
    push_lanes: frozenset[_Storage8616] = frozenset()


def _expression_dependencies_8616(
    expression: object, definitions: dict[_Storage8616, _CopyDependencies8616 | None],
    stack_offset: Callable[[c.CVariable], int | None],
) -> _CopyDependencies8616 | None:
    """Use exact live definitions and independent identities for input slots."""
    if not call_stack_argument_is_stable_8616(expression):
        return None
    offsets: set[int] = set()
    lanes: set[_Storage8616] = set()
    for node in _iter_c_nodes_deep_8616(expression):
        if not isinstance(node, (c.CVariable, c.CBinaryOp, c.CConstant, c.CTypeCast)):
            return None
        if not isinstance(node, c.CVariable):
            continue
        storage = _storage_8616(node)
        if storage is None:
            return None
        if storage in definitions:
            record = definitions[storage]
            if record is None:
                return None
            offsets.update(record.offsets)
            lanes.update(record.push_lanes)
        else:
            offset = stack_offset(node)
            if offset is None:
                return None
            offsets.add(offset)
    return _CopyDependencies8616(frozenset(offsets), frozenset(lanes))


def _replay_assignments_8616(
    prefix: Sequence[object], push_site: int, stack_offset: Callable[[c.CVariable], int | None],
) -> dict[_Storage8616, _CopyDependencies8616 | None]:
    """Retain only live copies within the straight-line suffix at this call."""
    definitions: dict[_Storage8616, _CopyDependencies8616 | None] = {}
    for statement in prefix:
        if not isinstance(statement, c.CAssignment) or not isinstance(statement.lhs, c.CVariable):
            definitions.clear()
            continue
        storage = _storage_8616(statement.lhs)
        if storage is None or not call_stack_argument_is_stable_8616(statement.rhs):
            definitions.clear()
            continue
        source = _expression_dependencies_8616(statement.rhs, definitions, stack_offset)
        definitions = {key: value if not key.overlaps(storage) else None for key, value in definitions.items()}
        if storage.kind is SimStackVariable:
            copied = storage.size == 1 and statement.tags.get("ins_addr") == push_site
            source = None if source is None or not copied else _CopyDependencies8616(
                source.offsets, source.push_lanes | {storage},
            )
        definitions[storage] = source
    return definitions


def call_argument_copy_dependencies_8616(
    root: object, call: c.CFunctionCall, expression: object, push_site: int,
    stack_offset: Callable[[c.CVariable], int | None],
) -> tuple[int, ...] | None:
    """Re-derive stack dependencies through a word's live PUSH-byte copies."""
    prefix = _unique_call_prefix_8616(root, call)
    if prefix is None:
        return None
    definitions = _replay_assignments_8616(prefix, push_site, stack_offset)
    source = _expression_dependencies_8616(expression, definitions, stack_offset)
    if source is None or len(source.push_lanes) != 2:
        return None
    low, high = sorted(source.push_lanes, key=lambda lane: lane.start)
    if low.region != high.region or low.start + 1 != high.start:
        return None
    return tuple(sorted(source.offsets))
