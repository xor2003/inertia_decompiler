# cython: language_level=3, infer_types=True
"""Typed architectural word-SP call-context layout and proof census.

Layer: Types/Lowering.
Responsibility: declare the source-bound call-input protocol shared by its
materializer and independent validation. Tags are candidates, never authority.
Consumes alias, widening, and typed facts
Do not recover semantics from COD, source, assembly, or rendered C text
"""
from __future__ import annotations

import builtins
import dataclasses
import operator
import typing
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import (
    SimType,
    SimTypeArray,
    SimTypeBottom,
    SimTypeFunction,
    SimTypeInt,
    SimTypePointer,
    SimTypeShort,
)
from angr.sim_variable import SimTemporaryVariable
from archinfo import Arch

from inertia.alias.call_stack_positions import CallStackPosition8616
from inertia.ir.core import IRFunctionArtifact

from .c_ast_utils import _iter_c_nodes_deep_8616
from .call_stack_value_uses import CallStackValueUse8616
from .entry_stack_pointer_capture import (
    ScopedCallPositionAuthority8616,
    StackPointerCaptureFunction8616,
)
from .gp_register_state import runtime_gp_expression_view_8616

CALL_STACK_INPUT_BINDING_TAG_8616: str = "inertia_call_stack_input_binding_8616"


class _CodegenCallSource8616(Protocol):
    """Active owned extensions on the native codegen boundary."""

    project: object
    cfunc: StackPointerCaptureFunction8616 | None
    _inertia_vex_ir_artifact: IRFunctionArtifact | None


class _NativeCallTarget8616(Protocol):
    """Native callee identity with its owning project scope."""

    addr: cython.longlong
    project: object


class _NativeProjectArchitecture8616(Protocol):
    """The native expression owner supplies the target's pointer architecture."""

    arch: Arch


@cython.ccall
def current_call_stack_source_8616(codegen: object) -> IRFunctionArtifact | None:
    """Admit the current function and the project owning its CALL evidence."""
    coordinates: object
    effect: object
    function: object
    block: object
    instruction: object
    boundary = cast(_CodegenCallSource8616, codegen)
    try:
        function, source, project = boundary.cfunc, boundary._inertia_vex_ir_artifact, boundary.project
    except AttributeError:
        return None
    if function is None or not isinstance(source, IRFunctionArtifact) or operator.ne(function.addr, source.function_addr):
        return None
    for block in source.blocks:
        for instruction in block.instrs:
            effect = instruction.call_stack_effect
            coordinates = effect.stack_coordinates if effect is not None else None
            if coordinates is not None and coordinates.source is not None and coordinates.source.project is not project:
                return None
    return source


@cython.ccall
def direct_call_target_8616(codegen: object, call: c.CFunctionCall) -> int | None:
    """Read a native target bound to this project, never a rendered function name."""
    if call.callee_func is None:
        return None
    try:
        callee = cast(_NativeCallTarget8616, call.callee_func)
        target, project = callee.addr, callee.project
    except AttributeError:
        return None
    return target if type(target) is int and project is cast(_CodegenCallSource8616, codegen).project else None


CallStackInputAuthority8616 = typing.TypeAliasType("CallStackInputAuthority8616", (  # noqa: UP040 - Cython cannot parse PEP 695 type statements.
    CallStackPosition8616 | ScopedCallPositionAuthority8616
))


@cython.ccall
def call_stack_authority_position_8616(
    authority: object,
) -> CallStackPosition8616 | None:
    """Project scalar coordinates from either authority variant.

    The universal variant IS the scalar proof; the scoped variant carries
    it as a read-only projection of retained live evidence. Neither scalar
    is authority by itself.
    """
    if type(authority) is CallStackPosition8616:
        return authority
    if type(authority) is ScopedCallPositionAuthority8616:
        return authority.position
    return None


@dataclasses.dataclass(frozen=True, )
class CallStackInputBinding8616:
    """Source authority and local identities for one ordered call context.

    Arguments are evaluated into their C value types before the SP input is
    installed. Arrays and function designators undergo the standard pointer
    conversion; scalar and pointer values retain their declared type. Then the
    call executes once. Required results are saved; discarded results do not
    acquire a synthetic use. Then the proven
    caller-after word is installed while preserving the current upper ESP.
    ``authority`` is the owned variant: a universal ``CallStackPosition8616``
    or a scoped ``ScopedCallPositionAuthority8616`` — never a bare scalar.
    """

    authority: CallStackInputAuthority8616
    entry_tmp_id: cython.longlong
    argument_tmp_ids: tuple[int, ...]
    result_tmp_id: int | None

    @property
    def position(self) -> CallStackPosition8616 | None:
        """Project scalar coordinates for layout; never proof by itself."""
        return call_stack_authority_position_8616(self.authority)












@cython.ccall
def call_stack_argument_is_stable_8616(expression: object) -> cython.bint:
    """Admit transparent argument expressions evaluated once before frame setup.

    Opaque operations, nested calls and assignment expressions refuse. A field
    of a variable is as transparent as the variable it selects from. This does
    not infer purity from a callee name or rendered expression.
    """
    node: object
    allowed = (c.CConstant, c.CVariable, c.CVariableField, c.CStructField, c.CBinaryOp, c.CUnaryOp, c.CTypeCast, c.CIndexedVariable)
    for node in _iter_c_nodes_deep_8616(expression):
        if not isinstance(node, allowed):
            return False
        if isinstance(node, c.CUnaryOp) and node.op not in {"Neg", "Not", "Reference", "Dereference"}:
            return False
    return isinstance(expression, c.CExpression)


@cython.ccall
def call_stack_argument_value_type_8616(expression: object) -> SimType | None:
    """Project C argument value conversion without copying arrays or functions.

    Their designators become pointers, as they do at the original call. Pointer
    width comes from the expression's native project, including when an array
    type has no attached architecture. An address-of expression converts to a
    pointer to its operand's declared type — the variable manager's type, the
    same source the C declaration renders — so a narrower typed view of the
    same storage must not re-type the address. No callee-name or rendered-text
    inference participates in this conversion.
    """
    operand: object
    if not isinstance(expression, c.CExpression) or not isinstance(expression.type, SimType):
        return None
    type_ = expression.type
    if isinstance(type_, SimTypeArray):
        pointee = type_.elem_type
    elif isinstance(type_, SimTypeFunction):
        pointee = type_
    elif isinstance(expression, c.CUnaryOp) and expression.op in {"Reference", "AddressOf"}:
        operand = expression.operand
        pointee = _address_of_pointee_type_8616(expression.codegen, operand)
        if pointee is None:
            return type_
    else:
        return type_
    try:
        project = cast(_CodegenCallSource8616, expression.codegen).project
        arch = cast(_NativeProjectArchitecture8616, project).arch
    except AttributeError:
        return None
    if not isinstance(arch, Arch):
        return None
    return SimTypePointer(pointee).with_arch(arch)


@cython.ccall
def _address_of_pointee_type_8616(codegen: object, operand: object) -> SimType | None:
    """Return the declared type an address-of operand's C declaration renders.

    The variable manager owns that type; the operand view's own snapshot may be
    a narrower typed byte view of the same storage, which gcc would reject
    against the rendered declaration.
    """
    # Dynamic third-party angr codegen boundary: the variable manager and the
    # operand's variable are optional attributes.
    manager = getattr(getattr(codegen, "cfunc", None), "variable_manager", None)
    variable = getattr(operand, "variable", None)
    if manager is None or variable is None:
        return None
    declared = None
    try:
        declared = manager.get_variable_type(variable)
    except AttributeError:
        return None
    if isinstance(declared, SimType) and not isinstance(declared, SimTypeArray):
        return declared
    return None


@cython.ccall
def call_stack_value_size_8616(type_: object) -> int | None:
    """Return assignable C value storage bytes; native void has no value slot.

    Arrays and functions require argument conversion before allocating storage;
    neither can be a return-value temporary.
    """
    if isinstance(type_, SimTypeBottom):
        return 0
    if not isinstance(type_, SimType) or isinstance(type_, (SimTypeArray, SimTypeFunction)):
        return None
    try:
        bits = type_.size
    except ValueError:
        return None
    return bits // 8 if type(bits) is int and bits > 0 and bits % 8 == 0 else None


@cython.ccall
def call_stack_temporary_8616(node: object, identity: cython.longlong) -> cython.bint:
    """Identify exact local temporary storage without unified register aliases."""
    return (isinstance(node, c.CVariable) and isinstance(node.variable, SimTemporaryVariable)
            and operator.eq(node.variable.tmp_id, identity) and node.unified_variable is None)


def call_stack_has_runtime_sp_8616(root: object) -> cython.bint:
    """Detect explicit runtime ESP observations through the register owner."""
    return any(isinstance(node, c.CVariable) and (view := runtime_gp_expression_view_8616(node)) is not None
               and view.parent_name == "esp" for node in builtins.iter(_iter_c_nodes_deep_8616(root)))


@dataclasses.dataclass(frozen=True, )
class CallStackContextLayout8616:
    """Parsed ordered context; source position and SP equations remain unproved."""

    marker: CallStackInputBinding8616
    call: c.CFunctionCall
    original_arguments: tuple[c.CExpression, ...]
    pre_write: c.CAssignment
    post_write: c.CAssignment


def _preserves_word_result_8616(stored: object, returned: object) -> cython.bint:
    """Prove a conversion between plain int and short with identical value ranges.

    A callee may have acquired its word prototype since the old context
    captured the default int return. Replaying that call is lossless only
    when both integer types have the same signedness and both occupy a word.
    Exclude pointers, named types, qualifiers and custom integer subclasses.
    """
    if type(stored) is not SimTypeInt or type(returned) is not SimTypeShort:
        return False
    if stored.label or returned.label or stored.qualifier or returned.qualifier:
        return False
    if type(stored.signed) is not bool or stored.signed is not returned.signed:
        return False
    return call_stack_value_size_8616(stored) == 2 and call_stack_value_size_8616(returned) == 2


@cython.ccall
def _layout_call(
    wrapper: c.CMultiStatementExpression, marker: CallStackInputBinding8616,
    invoked: object, republishing: cython.bint,
) -> c.CFunctionCall | None:
    """Require exact result storage, allowing a lossless refinement only for replay."""
    if marker.result_tmp_id is None:
        if not isinstance(invoked, c.CFunctionCall) or call_stack_value_size_8616(invoked.type) is None:
            return None
        if not isinstance(wrapper.expr, c.CTypeCast) or call_stack_value_size_8616(wrapper.expr.dst_type) != 0:
            return None
        if not isinstance(wrapper.expr.expr, c.CConstant) or wrapper.expr.expr.value != 0:
            return None
        return invoked
    if not isinstance(invoked, c.CAssignment) or not isinstance(invoked.rhs, c.CFunctionCall):
        return None
    call = invoked.rhs
    if call_stack_value_size_8616(call.type) in {None, 0}:
        return None
    if not call_stack_temporary_8616(invoked.lhs, marker.result_tmp_id) or not call_stack_temporary_8616(wrapper.expr, marker.result_tmp_id):
        return None
    stored = invoked.lhs.type
    if operator.ne(wrapper.expr.type, stored):
        return None
    if operator.ne(stored, call.type) and not (
        republishing and _preserves_word_result_8616(stored, call.type)
    ):
        return None
    return call


@cython.ccall
def _layout_arguments(marker: CallStackInputBinding8616, statements: list[object],
                      call: c.CFunctionCall) -> tuple[c.CExpression, ...] | None:
    """Require each transparent argument to be evaluated once before SP setup."""
    converted: object
    identity: object
    index: object
    args = call.args or []
    if operator.ne(len(args), len(marker.argument_tmp_ids)):
        return None
    originals: list[c.CExpression] = []
    for index, identity in enumerate(marker.argument_tmp_ids):
        assignment = statements[index]
        if not isinstance(assignment, c.CAssignment) or not call_stack_temporary_8616(assignment.lhs, identity):
            return None
        converted = call_stack_argument_value_type_8616(assignment.rhs)
        if converted is None or not call_stack_temporary_8616(args[index], identity):
            return None
        if operator.ne(assignment.lhs.type, converted) or operator.ne(args[index].type, converted):
            return None
        if not call_stack_argument_is_stable_8616(assignment.rhs):
            return None
        if call_stack_has_runtime_sp_8616(assignment.rhs):
            return None
        originals.append(assignment.rhs)
    return tuple(originals)


@cython.ccall
def call_stack_context_layout_8616(
    wrapper: object, *, value_use: CallStackValueUse8616 | None = None,
) -> CallStackContextLayout8616 | None:
    """Inspect layout; a supplied actual use prevents dropping a needed result.

    Omitting use information gives syntax inspection only, never validation
    authority. Source identity and register equations still require reproof.
    """
    return _inspect_context_layout_8616(wrapper, value_use, False)


@cython.ccall
def call_stack_republication_layout_8616(
    wrapper: object, *, value_use: CallStackValueUse8616,
) -> CallStackContextLayout8616 | None:
    """Recover inputs of an authenticated old publication for fresh lowering only.

    This is not a validation result. The new result capture and all its
    consumers must match the current prototype exactly after rematerialization.
    """
    return _inspect_context_layout_8616(wrapper, value_use, True)


def _inspect_context_layout_8616(
    wrapper: object, value_use: CallStackValueUse8616 | None, republishing: cython.bint,
) -> CallStackContextLayout8616 | None:
    """Bind every marker, call, argument and write in a stack context."""
    arguments: object
    call: object
    marker: object
    if not isinstance(wrapper, c.CMultiStatementExpression):
        return None
    marker = wrapper.tags.get(CALL_STACK_INPUT_BINDING_TAG_8616)
    if not isinstance(marker, CallStackInputBinding8616) or not isinstance(wrapper.stmts, c.CStatements):
        return None
    # A list, not a tuple rebuilt from its own inferred type: Cython 3.3.1
    # never finishes the module when ``identities`` is unpacked into itself.
    identities: list = [marker.entry_tmp_id, *marker.argument_tmp_ids]
    if marker.result_tmp_id is not None:
        identities.append(marker.result_tmp_id)
    count = len(marker.argument_tmp_ids)
    statements = list(wrapper.stmts.statements)
    if operator.ne(len(set(identities)), len(identities)) or operator.ne(len(statements), count + 3):
        return None
    pre, post = statements[count], statements[-1]
    if not isinstance(pre, c.CAssignment) or not isinstance(post, c.CAssignment):
        return None
    call = _layout_call(wrapper, marker, statements[count + 1], republishing)
    if call is None:
        return None
    if value_use is CallStackValueUse8616.UNKNOWN:
        return None
    if value_use is CallStackValueUse8616.VALUE and marker.result_tmp_id is None:
        return None
    arguments = _layout_arguments(marker, statements, call)
    return None if arguments is None else CallStackContextLayout8616(marker, call, arguments, pre, post)


@cython.ccall
def saved_call_context_result_8616(
    wrapper: object,
) -> tuple[CallStackInputBinding8616, c.CAssignment, c.CFunctionCall] | None:
    """Locate the result one published call context saved, when it saved any.

    Returns ``(marker, capture, call)`` for a context whose marker names a
    result temporary that both its capture assignment and its value are. A
    context materialized without a result, and any other shape, return
    ``None``. This reads the saved-result shape only; whether the caller
    observes that result is callsite evidence this contract never supplies.
    """
    capture: object
    count: cython.longlong
    marker: object
    statements: object
    if not isinstance(wrapper, c.CMultiStatementExpression):
        return None
    marker = wrapper.tags.get(CALL_STACK_INPUT_BINDING_TAG_8616)
    if (
        not isinstance(marker, CallStackInputBinding8616)
        or marker.result_tmp_id is None
        or not isinstance(wrapper.stmts, c.CStatements)
    ):
        return None
    count = len(marker.argument_tmp_ids)
    statements = list(wrapper.stmts.statements)
    if operator.ne(len(statements), count + 3):
        return None
    capture = statements[count + 1]
    if not isinstance(capture, c.CAssignment) or not isinstance(capture.rhs, c.CFunctionCall):
        return None
    if not (
        call_stack_temporary_8616(capture.lhs, marker.result_tmp_id)
        and call_stack_temporary_8616(wrapper.expr, marker.result_tmp_id)
    ):
        return None
    return marker, capture, capture.rhs
