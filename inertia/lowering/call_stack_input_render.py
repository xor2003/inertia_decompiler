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
import operator
import os

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimTypePointer
from angr.sim_variable import SimTemporaryVariable

from .c_ast_utils import _iter_c_nodes_deep_8616
from .call_stack_input_contracts import CALL_STACK_INPUT_BINDING_TAG_8616
from .semantic_cast import CSemanticCast8616

__all__ = ["CallInputRenderReplayStats8616", "replay_call_input_reference_pointees_8616"]


@cython.dataclasses.dataclass()
class CallInputRenderReplayStats8616:
    """Closed evidence counters for the reference pointee replay.

    ``raw`` counts binding-tagged wrappers, ``normalized`` those with a
    reference temporary, ``classified`` those whose pointee type is available,
    ``materialized`` those retyped, and ``failure`` the classified ones the
    tree kept.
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


def _wrapper_call_8616(wrapper: object) -> structured_c.CFunctionCall | None:
    """Return the wrapper's function call, else ``None``."""
    node: object
    for node in builtins.iter(_iter_c_nodes_deep_8616(wrapper)):
        if isinstance(node, structured_c.CFunctionCall):
            return node
    return None


def _call_parameter_types_8616(call: structured_c.CFunctionCall) -> tuple:
    """Return the callee's declared parameter types."""
    # Dynamic third-party angr boundary: the call's callee prototype is optional.
    prototype = getattr(getattr(call, "callee_func", None), "prototype", None)
    # Dynamic third-party angr boundary: the prototype's arg tuple is optional.
    return tuple(getattr(prototype, "args", ()) or ())


def _convert_pointer_argument_8616(
    codegen: object,
    call: structured_c.CFunctionCall,
    parameter_types: tuple,
    argument: object,
) -> object:
    """Wrap one pointer argument in the C conversion to its parameter type."""
    index: object
    parameter: object
    # Dynamic third-party angr boundary: the argument's type is optional.
    argument_type = getattr(argument, "type", None)
    for index, parameter in builtins.iter(builtins.enumerate(parameter_types)):
        if call.args is not None and index < len(call.args) and call.args[index] is argument:
            if (
                isinstance(parameter, SimTypePointer)
                and isinstance(argument_type, SimTypePointer)
                and argument_type is not parameter
            ):
                return CSemanticCast8616(argument_type, parameter, argument, codegen=codegen)
            return argument
    return argument



def _retype_declared_temporary_8616(cfunc: object, manager: object, variable: object, variable_type: object) -> None:
    """Retype the in-use view whose declaration renders one temporary.

    The tree's assignment node may be a regen clone carrying its own variable
    copy, so the view is matched by the temporary's identity (``tmp_id``), not
    by object identity.
    """
    # Dynamic third-party angr cfunc boundary: the in-use map is optional.
    variables_in_use = getattr(cfunc, "variables_in_use", None)
    if not isinstance(variables_in_use, dict):
        return
    # Dynamic third-party angr boundary: the temporary's id is optional.
    tmp_id = getattr(variable, "tmp_id", None)
    for candidate_variable, cvar in variables_in_use.items():
        # Dynamic third-party angr boundary: the candidate's id is optional.
        candidate_id = getattr(candidate_variable, "tmp_id", None)
        if candidate_id == tmp_id and isinstance(cvar, structured_c.CVariable):
            cvar.variable_type = variable_type
            # Dynamic third-party angr boundary: the manager setter is optional.
            setter = getattr(manager, "set_variable_type", None)
            if setter is not None:
                setter(candidate_variable, variable_type)
        _retype_unified_temporary_entry_8616(cfunc, tmp_id, variable_type)



def _retype_unified_temporary_entry_8616(cfunc: object, tmp_id: object, variable_type: object) -> None:
    """Rewrite one temporary's unified declaration entry with the new type.

    The rendered declaration list reads ``unified_local_vars`` entry tuples,
    so the entry's recorded type — not only the cvar or manager — must carry
    the replayed type.
    """
    entry: object
    # Dynamic third-party angr cfunc boundary: the unified map is optional.
    unified_locals = getattr(cfunc, "unified_local_vars", None)
    if not isinstance(unified_locals, dict):
        return
    for variable, entries in builtins.list(unified_locals.items()):
        # Dynamic third-party angr boundary: the unified key's id is optional.
        if getattr(variable, "tmp_id", None) != tmp_id or not isinstance(entries, (set, frozenset)):
            continue
        rebuilt = set()
        for entry in entries:
            if isinstance(entry, tuple) and len(entry) == 2:
                cvar, _vartype = entry
                if isinstance(cvar, structured_c.CVariable):
                    cvar.variable_type = variable_type
                rebuilt.add((cvar, variable_type))
            else:
                rebuilt.add(entry)
        unified_locals[variable] = rebuilt





def _convert_wrapper_call_arguments_8616(codegen: object, node: object, retyped_arguments: set) -> None:
    """Insert the C pointer conversions for one wrapper's retyped arguments."""
    call = _wrapper_call_8616(node)
    if call is None:
        return
    parameter_types = _call_parameter_types_8616(call)
    converted = [
        (
            _convert_pointer_argument_8616(codegen, call, parameter_types, argument)
            if id(argument) in retyped_arguments
            else argument
        )
        for argument in builtins.iter(tuple(call.args or ()))
    ]
    call.args = converted


def _replay_one_wrapper_8616(
    codegen: object, cfunc: object, manager: object, node: object,
    stats: CallInputRenderReplayStats8616,
) -> None:
    """Replay one binding-tagged wrapper's reference temporaries."""
    statements = _wrapper_statements_8616(node)
    assignments = _reference_assignments_8616(statements)
    if not assignments:
        return
    stats.normalized_fact_count += 1
    lhs_types: list = []
    for statement, _reference in builtins.iter(assignments):
        # Dynamic third-party angr boundary: the temporary view's type is optional.
        lhs_types.append(getattr(statement.lhs, "type", None))
    if os.environ.get("INERTIA_DEBUG_CALL_ARGUMENT_TYPES"):
        logging.getLogger(__name__).warning(
            "[csi-render-replay] raw_assignments=%s lhs_types=%s",
            len(assignments),
            [str(t) for t in lhs_types],
        )
    if not any(isinstance(lhs_type, SimTypePointer) for lhs_type in lhs_types):
        return
    stats.classified_fact_count += 1
    materialized = 0
    retyped_arguments: set = set()
    for (statement, _reference), lhs_type in builtins.zip(assignments, lhs_types, strict=True):
        if not isinstance(lhs_type, SimTypePointer):
            continue
        # Dynamic third-party angr boundary: the manager's type getter.
        getter = getattr(manager, "get_variable_type", None)
        # Dynamic third-party angr boundary: the manager's type setter.
        setter = getattr(manager, "set_variable_type", None)
        if getter is None or setter is None:
            continue
        if operator.eq(getter(statement.lhs.variable), lhs_type):
            continue
        setter(statement.lhs.variable, lhs_type)
        _retype_declared_temporary_8616(cfunc, manager, statement.lhs.variable, lhs_type)
        retyped_arguments.add(id(statement.lhs))
        materialized += 1
    if not materialized:
        return
    _convert_wrapper_call_arguments_8616(codegen, node, retyped_arguments)
    stats.materialized_count += materialized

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
    codegen._inertia_call_input_render_replay_stats_8616 = stats
    return stats
