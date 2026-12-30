# cython: language_level=3, infer_types=True
"""Replay the reference wrapper temporaries' pointee types before every render.

Layer: Types/Lowering.
Responsibility: a call-input wrapper evaluates each argument into a temporary
whose type the materialization derived from the source expression at that
moment. For an address-of argument the pointee's declared type — the variable
manager's type, the same source the C declaration renders — may be published
only later in the pipeline, so the temporary can carry a stale byte-view
pointer. This replay re-types each reference wrapper temporary from the
manager's current pointee type and inserts the C pointer conversion at the
call boundary when the callee's declared parameter type still differs.
Consumes the typed facts the call-input owner already recorded; introduces no
new semantics. Do not recover semantics from COD, source, assembly, or
rendered C text.
"""

from __future__ import annotations

import builtins
import logging
import os
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimType, SimTypeArray, SimTypeChar, SimTypeFunction, SimTypeInt, SimTypePointer
from angr.sim_variable import SimStackVariable, SimTemporaryVariable

from .c_ast_utils import _iter_c_nodes_deep_8616
from .call_stack_input_contracts import CALL_STACK_INPUT_BINDING_TAG_8616
from .semantic_cast import CSemanticCast8616

__all__ = ["CallInputRenderReplayStats8616", "replay_call_input_reference_pointees_8616"]


@cython.dataclasses.dataclass()
class CallInputRenderReplayStats8616:
    """Closed evidence counters for the reference pointee replay.

    ``raw`` counts binding-tagged wrappers, ``normalized`` those with a
    reference temporary. Classified assignments require a conversion,
    materialized assignments received it, and failures keep the old tree.
    An already identical scalar pointer needs no conversion.
    """

    raw_fact_count: int = 0
    normalized_fact_count: int = 0
    classified_fact_count: int = 0
    materialized_count: int = 0
    failure_count: int = 0

    @property
    def changed(self) -> cython.bint:
        """Return whether at least one temporary was retyped."""
        return bool(self.materialized_count > 0)


class _RenderCodegen8616(Protocol):
    """The angr codegen attachment for the latest reference replay."""

    _inertia_call_input_render_replay_stats_8616: CallInputRenderReplayStats8616


def _wrapper_statements_8616(wrapper: object) -> tuple:
    """Return one wrapper's ordered statements, empty when absent."""
    # Dynamic third-party angr boundary: the wrapper's statement block is optional.
    block = getattr(wrapper, "stmts", None)
    if isinstance(block, structured_c.CStatements):
        return tuple(block.statements or ())
    return ()


def _reference_assignments_8616(statements: tuple) -> list:
    """Return the ``temporary = &operand`` assignments of one wrapper."""
    pairs: list = []
    statement: object
    rhs: object
    for statement in builtins.iter(statements):
        if not isinstance(statement, structured_c.CAssignment):
            continue
        rhs = statement.rhs
        if (
            isinstance(rhs, structured_c.CUnaryOp)
            and rhs.op in {"Reference", "AddressOf"}
            and isinstance(statement.lhs, structured_c.CVariable)
            and isinstance(statement.lhs.variable, SimTemporaryVariable)
        ):
            pairs.append((statement, rhs))
    return pairs


def _same_scalar_pointer_8616(source: SimTypePointer, target: SimTypePointer) -> bool:
    """Recognize identical bound scalar address types without trusting angr equality alone."""
    if type(source) is not SimTypePointer or type(target) is not SimTypePointer:
        return False
    if source._arch is None or source._arch is not target._arch:
        return False
    left, right = source.pts_to, target.pts_to
    if not isinstance(left, (SimTypeChar, SimTypeInt)) or not isinstance(right, (SimTypeChar, SimTypeInt)):
        return False
    if type(left) is not type(right):
        return False
    return bool(
        source.offset == target.offset
        and source.disposition == target.disposition
        and source.qualifier == target.qualifier
        and source.label == target.label
        and left.qualifier == right.qualifier
        and left.label == right.label
        and left.signed is right.signed
        and source == target
    )


def _replay_one_wrapper_8616(
    codegen: object, cfunc: object, manager: object, node: object,
    stats: CallInputRenderReplayStats8616,
) -> None:
    """Cast one wrapper's reference assignments to the callee's parameter type.

    The C declaration fixes the address expression's pointee (the declared slot
    type), while the callee's parameter may view the same storage through a
    different pointee width; the machine passes one 16-bit address. The
    assignment's right-hand side carries the explicit C pointer conversion, so
    the temporary keeps the parameter's type the call already expects.
    """
    statements = _wrapper_statements_8616(node)
    assignments = _reference_assignments_8616(statements)
    if not assignments:
        return
    stats.normalized_fact_count += 1
    materialized = 0
    for statement, reference in assignments:
        # Dynamic third-party angr boundary: the temporary's type is optional.
        target = getattr(statement.lhs, "type", None)
        pointee = _render_pointee_type_8616(cfunc, manager, reference.operand)
        pointer = _pointer_to_8616(codegen, pointee)
        if (
            not isinstance(target, SimTypePointer)
            or not isinstance(pointer, SimTypePointer)
            or _same_scalar_pointer_8616(pointer, target)
        ):
            if os.environ.get("INERTIA_DEBUG_CALL_ARGUMENT_TYPES"):
                logging.getLogger(__name__).warning(
                    "[csi-cast-skip] target=%s pointee=%s",
                    target, pointee,
                )
            continue
        if os.environ.get("INERTIA_DEBUG_CALL_ARGUMENT_TYPES"):
            logging.getLogger(__name__).warning(
                "[csi-cast] target=%s pointee=%s",
                target, pointee,
            )
        stats.classified_fact_count += 1
        statement.rhs = CSemanticCast8616(pointer, target, reference, codegen=codegen)
        materialized += 1
    if materialized:
        stats.materialized_count += materialized


def _pointer_to_8616(codegen: object, pointee: object) -> object:
    """Return the project-bound pointer to one pointee type, else ``None``."""
    if not isinstance(pointee, SimType):
        return None
    # Dynamic third-party angr codegen boundary: the project carries the arch.
    arch = getattr(getattr(codegen, "project", None), "arch", None)
    pointer = SimTypePointer(pointee)
    if arch is None:
        return pointer
    try:
        return pointer.with_arch(arch)
    except AttributeError:
        return pointer


def _render_pointee_type_8616(cfunc: object, manager: object, operand: object) -> object:
    """Return the operand's declared type at render time, resolving a clone.

    The variable manager's type is the declaration's source; a regenerated tree
    may clone the operand's variable, and the manager's type may live under the
    original in-use variable (matched by the stack identity fields) or only in
    the unified declaration entry the renderer prints.
    """
    # Dynamic third-party angr boundary: the operand's variable is optional.
    variable = getattr(operand, "variable", None)
    if variable is None:
        return None
    # Dynamic third-party angr boundary: the manager's type getter.
    getter = getattr(manager, "get_variable_type", None)
    declared = getter(variable) if getter is not None else None
    if not isinstance(declared, SimType):
        original = _original_stack_variable_8616(cfunc, variable)
        if original is not None and original is not variable and getter is not None:
            declared = getter(original)
    if not isinstance(declared, SimType):
        declared = _unified_entry_type_8616(cfunc, variable)
    if isinstance(declared, SimType) and not isinstance(declared, (SimTypeArray, SimTypeFunction)):
        return declared
    return None


def _original_stack_variable_8616(cfunc: object, variable: object) -> object:
    """Return the in-use stack variable with one cloned variable's identity."""
    if not isinstance(variable, SimStackVariable):
        return None
    # Dynamic third-party angr boundary: the in-use map is optional.
    variables_in_use = getattr(cfunc, "variables_in_use", None)
    if not isinstance(variables_in_use, dict):
        return None
    identity = (variable.base, variable.offset, variable.size, variable.name)
    for candidate in variables_in_use:
        if (
            isinstance(candidate, SimStackVariable)
            and (candidate.base, candidate.offset, candidate.size, candidate.name) == identity
        ):
            return candidate
    return None


def _unified_entry_type_8616(cfunc: object, variable: object) -> object:
    """Return the unified declaration entry's recorded type for one slot.

    The rendered declaration prints the unified entry's type, which the
    variable manager may no longer (or not yet) hold; the entry itself is the
    render-time truth for the declared pointee.
    """
    entry: object
    vartype: object
    if not isinstance(variable, SimStackVariable):
        return None
    # Dynamic third-party angr boundary: the unified map is optional.
    unified_locals = getattr(cfunc, "unified_local_vars", None)
    if not isinstance(unified_locals, dict):
        return None
    identity = (variable.base, variable.offset, variable.size, variable.name)
    for key, entries in unified_locals.items():
        if not isinstance(entries, (set, frozenset, tuple, list)):
            continue
        if not isinstance(key, SimStackVariable):
            continue
        if (key.base, key.offset, key.size, key.name) != identity:
            continue
        for entry in entries:
            if isinstance(entry, tuple) and len(entry) == 2:
                vartype = entry[1]
                if isinstance(vartype, SimType) and not isinstance(
                    vartype, (SimTypeArray, SimTypeFunction)
                ):
                    return vartype
    return None


def replay_call_input_reference_pointees_8616(codegen: object) -> CallInputRenderReplayStats8616:
    """Re-type reference wrapper temporaries from the manager's declared pointees.

    A binding-tagged wrapper's ``temporary = &local`` carries the pointee type
    the source expression had at materialization time; the declaration may
    publish a different declared type later. The temporary, and the call
    argument that passes it, are replayed against the manager's current type so
    the rendered assignment and call type-check against the declaration.
    """
    stats = CallInputRenderReplayStats8616()
    # Dynamic third-party angr codegen boundary: the C function, its tree and
    # the variable manager are optional attributes.
    # Dynamic third-party angr codegen boundary: the C function is optional.
    cfunc = getattr(codegen, "cfunc", None)
    # Dynamic third-party angr codegen boundary: its statement tree is optional.
    root = getattr(cfunc, "statements", None)
    # Dynamic third-party angr codegen boundary: its variable manager is optional.
    manager = getattr(cfunc, "variable_manager", None)
    if root is None or manager is None:
        return stats
    node: object
    for node in builtins.iter(_iter_c_nodes_deep_8616(root)):
        # Dynamic third-party angr boundary: a node's tags are optional.
        tags = getattr(node, "tags", None)
        if (
            not isinstance(node, structured_c.CMultiStatementExpression)
            or not isinstance(tags, dict)
            or CALL_STACK_INPUT_BINDING_TAG_8616 not in tags
        ):
            continue
        stats.raw_fact_count += 1
        _replay_one_wrapper_8616(codegen, cfunc, manager, node, stats)
    stats.failure_count = max(0, stats.classified_fact_count - stats.materialized_count)
    # Dynamic third-party angr codegen boundary: the codegen carries the stats.
    cast(_RenderCodegen8616, codegen)._inertia_call_input_render_replay_stats_8616 = stats
    return stats
