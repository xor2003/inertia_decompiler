"""Keep a terminal call at its original point while returning its result.

Layer: Structuring.
Responsibility: bind a call and empty return across linear statement groups,
then capture its scalar result without moving the caller's cleanup.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import SimTypeInt, SimTypeShort
from angr.sim_variable import SimTemporaryVariable

from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.lowering.call_stack_input_contracts import call_stack_argument_is_stable_8616, direct_call_target_8616

TERMINAL_CALL_CAPTURE_TAG_8616: str = "inertia_terminal_call_capture_8616"


@dataclass(frozen=True)
class TerminalCallCapture8616:
    """An exact existing call statement and its normal empty return."""

    container: c.CStatements
    index: int
    call: c.CFunctionCall
    return_container: c.CStatements
    return_index: int
    terminal: c.CReturn


def _linear_statements_8616(root: c.CStatements) -> Iterator[tuple[c.CStatements, int, object]]:
    """Flatten plain sequence groups and keep control-flow statements opaque."""
    for index, statement in enumerate(root.statements):
        if isinstance(statement, c.CStatements):
            yield from _linear_statements_8616(statement)
        else:
            yield root, index, statement


def _linear_cleanup_8616(statement: object) -> bool:
    """Admit an existing direct assignment with a transparent RHS."""
    return (isinstance(statement, c.CAssignment) and isinstance(statement.lhs, c.CVariable)
            and call_stack_argument_is_stable_8616(statement.rhs))


def has_empty_terminal_return_8616(root: object) -> bool:
    """Check for the empty return that may justify opening a scoped call context."""
    current = root
    while isinstance(current, c.CStatements) and current.statements:
        current = current.statements[-1]
    return isinstance(current, c.CReturn) and current.retval is None


def terminal_call_capture_site_8616(root: object) -> TerminalCallCapture8616 | None:
    """Find a scalar call followed only by cleanup and an empty terminal return."""
    if not isinstance(root, c.CStatements):
        return None
    statements = tuple(_linear_statements_8616(root))
    if len(statements) < 2:
        return None
    return_container, return_index, terminal = statements[-1]
    if not isinstance(terminal, c.CReturn) or terminal.retval is not None:
        return None
    for container, index, statement in reversed(statements[:-1]):
        if _linear_cleanup_8616(statement):
            continue
        call = statement.expr if isinstance(statement, c.CExpressionStatement) else statement
        if not isinstance(call, c.CFunctionCall):
            return None
        if not isinstance(call.type, (SimTypeInt, SimTypeShort)) or call.type.size != 16:
            return None
        return TerminalCallCapture8616(container, index, call, return_container, return_index, terminal)
    return None


def capture_terminal_call_result_8616(
    root: object, codegen: object, site: TerminalCallCapture8616,
    target_addr: int | None, return_instruction_addr: int | None,
) -> bool:
    """Publish one fresh word local after native proof binds the exact RET."""
    if return_instruction_addr is None or site.terminal.tags.get("ins_addr") != return_instruction_addr:
        return False
    if target_addr is None or direct_call_target_8616(codegen, site.call) != target_addr:
        return False
    if site != terminal_call_capture_site_8616(root):
        return False
    function = site.call.codegen.cfunc
    return_type = function.functy.returnty
    if not isinstance(return_type, (SimTypeInt, SimTypeShort)) or return_type.size != 16:
        return False
    identities = [node.variable.tmp_id for node in _iter_c_nodes_deep_8616(root)
                  if isinstance(node, c.CVariable) and isinstance(node.variable, SimTemporaryVariable)]
    identities.extend(variable.tmp_id for variable in function.variables_in_use
                      if isinstance(variable, SimTemporaryVariable))
    temporary = SimTemporaryVariable(max(identities, default=-1) + 1, 2)
    tags = {TERMINAL_CALL_CAPTURE_TAG_8616: True}
    carrier = c.CVariable(temporary, variable_type=site.call.type, tags=tags, codegen=codegen)
    previous = site.container.statements[site.index]
    assignment = c.CAssignment(carrier, site.call, tags={**previous.tags, **tags}, codegen=codegen)
    function.variables_in_use[temporary] = carrier
    site.container.statements[site.index] = assignment
    site.terminal.retval = carrier
    return True
