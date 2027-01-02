# cython: language_level=3, infer_types=True
"""Capture one architectural entry-SP scalar for independent Types consumers.

Layer: Types/Lowering.
Responsibility: own the dominating immutable word capture, exact runtime input
expression and source-bound use census shared by return and call consumers.
Every retained use is freshly reproduced; a marker never supplies authority.
Consumes alias, widening, and typed facts
Do not recover semantics from COD, source, assembly, or rendered C text
"""
from __future__ import annotations

import builtins
import dataclasses
import operator
import os
import typing
from collections.abc import Iterable, MutableMapping
from enum import StrEnum
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import SimType, SimTypeInt, SimTypeLong, SimTypeShort
from angr.sim_variable import SimMemoryVariable, SimTemporaryVariable, SimVariable

from inertia.alias.call_stack_positions import CallStackPosition8616, call_stack_position_is_current_8616
from inertia.alias.scoped_call_stack_context import ScopedCallStackContext8616
from inertia.alias.scoped_call_stack_positions import (
    ScopedCallStackPositionResult8616,
    prove_scoped_call_stack_position_8616,
    scoped_capture_positions_current_8616,
)
from inertia.ir.core import IRFunctionArtifact
from inertia.ir.real16_invocation_domain import Real16InvocationDomain8616
from inertia.semantics.numeric_stack_pointer_returns import (
    NumericStackPointerReturn8616,
    prove_numeric_stack_pointer_return_8616,
)

from .c_ast_utils import _iter_c_nodes_deep_8616
from .gp_register_state import _record_runtime_gp_global_8616, runtime_gp_state_expr_8616
from .packed_flags_state import _FlagsCodegen8616, _is_runtime_flags_read_8616
from .physical_registers import physical_register_view_8616

_CAPTURE_TAG = "inertia_entry_sp_capture_8616"
_WORD_MASK = 0xffff


class ScopedCallPositionAuthority8616:
    """Read-only scoped authority; projections never replace live Alias proof.

    A plain class, never a dataclass: ``dataclasses.asdict`` must not recurse
    the retained project/domain runtime objects. It retains a single
    ``ScopedCallStackPositionResult8616`` — the only source of coordinates
    and proof ownership — and projects it read-only. Copying retains the live
    handle; diagnostics are handled explicitly by the snapshot encoder.
    """

    __slots__ = ("_result",)

    def __init__(self, result: ScopedCallStackPositionResult8616) -> None:
        """Retain the single source of coordinates and proof ownership."""
        self._result = result

    @property
    def result(self) -> ScopedCallStackPositionResult8616:
        """Return the retained Alias publication without a separate scalar state."""
        return self._result

    @property
    def position(self) -> CallStackPosition8616 | None:
        """Project coordinates for layout; consumption still requires revalidation."""
        return self.result.proof

    def _identity_key(self) -> tuple[CallStackPosition8616 | None, cython.longlong, cython.longlong, cython.longlong, cython.longlong, cython.longlong, cython.longlong]:
        """Distinguish proof ownership even when all scalar coordinates agree."""
        result = self.result
        return (self.position, id(result.artifact), id(result.call), id(result.carrier),
                id(result.caller_scope), id(result.callee_scope), id(result.context))

    def __eq__(self, other: object) -> cython.bint:
        """Compare coordinates and every retained provenance identity."""
        return type(other) is ScopedCallPositionAuthority8616 and operator.eq(self._identity_key(), other._identity_key())

    def __hash__(self) -> cython.longlong:
        """Use the same live provenance identity as equality."""
        return hash(self._identity_key())

    def __copy__(self) -> ScopedCallPositionAuthority8616:
        """Keep the live authority when copying syntax in this process."""
        return self

    def __deepcopy__(self, memo: dict[int, object]) -> ScopedCallPositionAuthority8616:
        """Copy syntax without cloning or downgrading its proof capability."""
        memo[id(self)] = self
        return self

    def __repr__(self) -> str:
        """Keep runtime project and domain objects out of diagnostics."""
        return f"ScopedCallPositionAuthority8616(position={self.position!r})"

    def is_current_for(
        self, source: IRFunctionArtifact, *,
        scoped_context: object,
        scoped_caller_scope: Real16InvocationDomain8616 | None,
    ) -> cython.bint:
        """Authenticate retained and offered proof contexts against current Alias."""
        binding: object
        position: object
        result, position = self.result, self.position
        if position is None or result.artifact is not source:
            return False
        if scoped_context is None or type(scoped_context) is not ScopedCallStackContext8616:
            return False
        binding = scoped_context.for_callsite(position.callsite_addr)
        if result.carrier is None:
            # A universal-transfer site keeps no carrier and no callee domain;
            # no binding may have appeared for it, and its own retained
            # context must reproduce the position before any offered one does.
            if binding is not None or result.callee_scope is not None:
                return False
            if operator.ne(result.position_for(scoped_caller_scope, None), position):
                return False
            return bool(
                scoped_context is result.context
                or self._fresh_under(source, scoped_context, scoped_caller_scope, None)
            )
        if binding is None or binding.carrier is not result.carrier:
            return False
        if operator.ne(result.position_for(scoped_caller_scope, binding.callee_scope), position):
            return False
        if scoped_context is result.context:
            return True
        return self._fresh_under(source, scoped_context, scoped_caller_scope, binding.callee_scope)

    def _fresh_under(
        self, source: IRFunctionArtifact, scoped_context: ScopedCallStackContext8616,
        scoped_caller_scope: Real16InvocationDomain8616 | None,
        callee_scope: Real16InvocationDomain8616 | None,
    ) -> cython.bint:
        """Re-run the scoped proof under the offered context; require the retained position."""
        position = self.position
        fresh = prove_scoped_call_stack_position_8616(
            source, self.result.block_addr, self.result.instruction_index,
            scoped_caller_scope, callee_scope, context=scoped_context,
        )
        return fresh.failure is None and operator.eq(fresh.proof, position)


EntryStackPointerUse8616 = typing.TypeAliasType(  # noqa: UP040 - Cython cannot parse PEP 695 type statements.
    "EntryStackPointerUse8616",
    NumericStackPointerReturn8616
    | CallStackPosition8616
    | ScopedCallPositionAuthority8616,
)


class EntryStackPointerCaptureFailure8616(StrEnum):
    """Source or storage defects preventing a shared architectural capture."""

    SOURCE_CHANGED = "source_changed"
    FUNCTION_SCOPE_MISMATCH = "function_scope_mismatch"
    INVALID_CAPTURE = "invalid_capture"
    NO_ENTRY_SEQUENCE = "no_entry_sequence"


@dataclasses.dataclass(frozen=True, )
class EntryStackPointerCapture8616:
    """Candidate capture scope and uses; current source and initializer must verify."""

    function_addr: cython.longlong
    uses: tuple[EntryStackPointerUse8616, ...]


@dataclasses.dataclass(frozen=True, )
class EntryStackPointerCaptureResult8616:
    """Closed outcome of one capture request without serializing native objects."""

    value: c.CVariable | None
    changed_count: cython.longlong
    source_proven: cython.bint
    failure: EntryStackPointerCaptureFailure8616 | None

    def to_dict(self) -> dict[str, object]:
        """Expose the source-to-storage census and typed failure to diagnostics."""
        return {
            "raw_fact_count": 1, "normalized_fact_count": 1,
            "classified_fact_count": int(self.source_proven),
            "materialized_count": int(self.value is not None),
            "failure_count": int(self.failure is not None),
            "changed_count": self.changed_count,
            "failure": self.failure.value if self.failure is not None else None,
        }


class _VariableManager8616(Protocol):
    """Native variable type publication boundary used by scalar capture."""

    def set_variable_type(self, variable: SimVariable, type_: SimType) -> None:
        """Register a newly materialized local with its exact storage type."""

    def get_variable_type(self, variable: SimVariable) -> SimType | None:
        """Read the actual local declaration used by native code generation."""
        ...



class StackPointerCaptureFunction8616(Protocol):
    """Native function declaration and entry-sequence boundary."""

    addr: cython.longlong
    statements: object
    variables_in_use: MutableMapping[SimVariable, c.CVariable]
    variable_manager: _VariableManager8616

    def refresh(self) -> None:
        """Rebuild local declarations after storage publication."""



@cython.ccall
def _unsigned_width(expression: c.CExpression, bits: cython.longlong) -> cython.bint:
    """Check an architecture-bound native unsigned scalar type."""
    type_ = expression.type
    return (isinstance(type_, SimTypeInt) and not type_.signed
            and type_._arch is not None and operator.eq(type_.size, bits))



@cython.ccall
def _same_runtime_read(actual: object, expected: object, depth: cython.longlong = 0) -> cython.bint:
    """Validate only the canonical runtime helper's bounded expression shape."""
    if depth > 3 or type(actual) is not type(expected):
        return False
    if isinstance(actual, c.CVariable) and isinstance(expected, c.CVariable):
        left, right = actual.variable, expected.variable
        return (isinstance(left, SimMemoryVariable) and isinstance(right, SimMemoryVariable)
                and actual.unified_variable is None and _unsigned_width(actual, 32)
                and (left.addr, left.size, left.name, left.region, left.category)
                == (right.addr, right.size, right.name, right.region, right.category))
    if isinstance(actual, c.CConstant) and isinstance(expected, c.CConstant):
        return operator.eq(actual.value, expected.value) and _unsigned_width(actual, 32)
    if isinstance(actual, c.CBinaryOp) and isinstance(expected, c.CBinaryOp):
        return (operator.eq(actual.op, expected.op)
                and _same_runtime_read(actual.lhs, expected.lhs, depth + 1)
                and _same_runtime_read(actual.rhs, expected.rhs, depth + 1))
    return False



@cython.ccall
def _same_local(node: object, value: c.CVariable) -> cython.bint:
    """Match exact local temporary storage, never an architectural register name."""
    return (isinstance(node, c.CVariable) and isinstance(node.variable, SimTemporaryVariable)
            and isinstance(value.variable, SimTemporaryVariable)
            and operator.eq(node.variable.tmp_id, value.variable.tmp_id)
            and node.variable.size == value.variable.size == 2
            and node.unified_variable is None and _unsigned_width(node, 16))



def _entry_initializer_8616(statement: object) -> bool:
    """Allow only side-effect-free sibling inputs before the authenticated SP read."""
    if not isinstance(statement, c.CAssignment):
        return False
    lhs, rhs = statement.lhs, statement.rhs
    if isinstance(lhs, c.CVariable) and isinstance(lhs.variable, SimTemporaryVariable):
        return isinstance(rhs, c.CConstant) or (
            isinstance(rhs, c.CVariable) and isinstance(rhs.variable, SimMemoryVariable)
        )
    if not _is_runtime_flags_read_8616(rhs):
        return False
    view = physical_register_view_8616(lhs)
    project = cast(_FlagsCodegen8616, statement.codegen).project
    if view is None or project is None:
        return False
    return (view.reg_offset, view.width) == project.arch.registers.get("flags")


def _is_entry_definition_8616(root: c.CStatements, assignment: c.CAssignment) -> bool:
    """A top-level write must dominate uses, with no branch, effect or earlier SP write."""
    for statement in root.statements:
        if statement is assignment:
            return True
        if not _entry_initializer_8616(statement):
            return False
    return False


def _capture_address_taken_8616(root: object, value: c.CVariable) -> bool:
    """Recognize an escaping address separately from a changed definition."""
    for node in _iter_c_nodes_deep_8616(root):
        if isinstance(node, c.CUnaryOp) and node.op == "Reference" and any(
            _same_local(child, value) for child in _iter_c_nodes_deep_8616(node)
        ):
            return True
    return False


@cython.ccall
def entry_stack_pointer_projection_8616(value: c.CVariable, offset: cython.longlong, codegen: object) -> c.CBinaryOp:
    """Emit exact modulo-16 addition without signed promotion or pointer recovery."""
    wide = SimTypeLong(False)
    added = c.CBinaryOp("Add", value, c.CConstant(offset & _WORD_MASK, wide, codegen=codegen), codegen=codegen)
    return c.CBinaryOp("And", added, c.CConstant(_WORD_MASK, wide, codegen=codegen), codegen=codegen)



@cython.ccall
def is_entry_stack_pointer_projection_8616(expression: object, value: c.CVariable, offset: cython.longlong) -> cython.bint:
    """Recognize only an already materialized exact owned scalar projection."""
    if not isinstance(expression, c.CBinaryOp) or expression.op != "And":
        return False
    added, mask = expression.lhs, expression.rhs
    if not isinstance(added, c.CBinaryOp) or added.op != "Add":
        return False
    delta = added.rhs
    return (isinstance(mask, c.CConstant) and operator.eq(mask.value, _WORD_MASK)
            and isinstance(delta, c.CConstant) and operator.eq(delta.value, (offset & _WORD_MASK))
            and _same_local(added.lhs, value) and _unsigned_width(mask, 32)
            and _unsigned_width(delta, 32))



def _existing_capture_value_8616(
    function: StackPointerCaptureFunction8616, assignment: c.CAssignment, expected: c.CExpression,
    *, allow_escape: bool = False,
) -> c.CVariable | None:
    """Authenticate the unique entry definition before deciding whether it can be shared."""
    root = function.statements
    marker = assignment.tags.get(_CAPTURE_TAG)
    if not isinstance(root, c.CStatements) or not _is_entry_definition_8616(root, assignment):
        return None
    if (not isinstance(marker, EntryStackPointerCapture8616)
            or marker.function_addr != function.addr or not _same_runtime_read(assignment.rhs, expected)):
        return None
    value = assignment.lhs
    if not isinstance(value, c.CVariable) or not _same_local(value, value):
        return None
    for node in _iter_c_nodes_deep_8616(root):
        if isinstance(node, c.CAssignment) and node is not assignment and _same_local(node.lhs, value):
            return None
    if not allow_escape and _capture_address_taken_8616(root, value):
        return None
    return value


def _fresh_temporary_id_8616(
    function: StackPointerCaptureFunction8616, nodes: tuple[object, ...], preferred_tmp_id: int,
) -> int:
    """Preserve a regenerated wrapper's temporary id only while it is unoccupied."""
    used = {node.variable.tmp_id for node in nodes
            if isinstance(node, c.CVariable) and isinstance(node.variable, SimTemporaryVariable)}
    used.update(var.tmp_id for var in function.variables_in_use if isinstance(var, SimTemporaryVariable))
    if preferred_tmp_id >= 0:
        if preferred_tmp_id not in used:
            return preferred_tmp_id
        path = os.environ.get("INERTIA_DEBUG_PASS_TIMES")
        if path:
            holders = [node for node in nodes if isinstance(node, c.CVariable)
                       and isinstance(node.variable, SimTemporaryVariable)
                       and node.variable.tmp_id == preferred_tmp_id]
            shapes = tuple(type(holder).__name__ for holder in holders[:4])
            with open(path, "a") as stream:
                stream.write(f"[pass] PT preferred={preferred_tmp_id} occupied holders={len(holders)} "
                             f"shapes={shapes} used={tuple(sorted(used))[:12]}\n")
    return max(used, default=-1) + 1


def _prepare_entry_capture(
    codegen: object, function: StackPointerCaptureFunction8616, nodes: tuple[object, ...],
    captures: list[c.CAssignment], marker: EntryStackPointerCapture8616,
    preferred_tmp_id: int = -1,
) -> tuple[c.CVariable | None, int, EntryStackPointerCaptureFailure8616 | None]:
    """Only a missing definition or a valid but escaped local permits a new read."""
    root = function.statements
    expected = runtime_gp_state_expr_8616("sp", codegen=codegen, function_addr=function.addr)
    if expected is None:
        return None, 0, EntryStackPointerCaptureFailure8616.NO_ENTRY_SEQUENCE
    if captures:
        previous = captures[0]
        value = _existing_capture_value_8616(function, previous, expected, allow_escape=True)
        if value is None:
            return None, 0, EntryStackPointerCaptureFailure8616.INVALID_CAPTURE
        if not _capture_address_taken_8616(root, value):
            changed = int(previous.tags[_CAPTURE_TAG] != marker)
            if changed:
                previous.tags[_CAPTURE_TAG] = marker
            return value, changed, None
    if not isinstance(root, c.CStatement):
        return None, 0, EntryStackPointerCaptureFailure8616.NO_ENTRY_SEQUENCE
    fresh_id = _fresh_temporary_id_8616(function, nodes, preferred_tmp_id)
    temporary = SimTemporaryVariable(fresh_id, 2)
    value = c.CVariable(temporary, variable_type=SimTypeShort(False), codegen=codegen)
    assignment = c.CAssignment(value, expected, codegen=codegen, tags={_CAPTURE_TAG: marker})
    if isinstance(root, c.CStatements):
        root.statements = [assignment, *root.statements]
    else:
        function.statements = c.CStatements([assignment, root], codegen=codegen)
    if captures:
        # Escaped storage may still be read by the old expression. Retire only
        # its authority to supply a new consumer, never its defining write.
        del captures[0].tags[_CAPTURE_TAG]
    function.variables_in_use[temporary] = value
    assert value.variable_type is not None
    function.variable_manager.set_variable_type(temporary, value.variable_type)
    _record_runtime_gp_global_8616(codegen, "esp")
    return value, 1, None


class _CodegenCapture8616(Protocol):
    """Native codegen boundary retaining its active function declaration."""

    cfunc: StackPointerCaptureFunction8616 | None
    _inertia_vex_ir_artifact: IRFunctionArtifact | None
    _inertia_last_entry_capture_marker_8616: EntryStackPointerCapture8616 | None


@cython.ccall
def _published_source_is_current_8616(codegen: object, source: IRFunctionArtifact) -> cython.bint:
    """Require the current source publication at the dynamic native boundary."""
    try:
        published = cast(_CodegenCapture8616, codegen)._inertia_vex_ir_artifact
    except AttributeError:
        return False
    return published is source


@cython.ccall
def _use_position(use: EntryStackPointerUse8616) -> CallStackPosition8616 | None:
    """Project scalar coordinates for ordering; never authority by itself."""
    if isinstance(use, ScopedCallPositionAuthority8616):
        return use.position
    if isinstance(use, CallStackPosition8616):
        return use
    return None


@cython.ccall
def _use_order(use: EntryStackPointerUse8616) -> tuple[cython.longlong, cython.longlong, cython.longlong, cython.longlong, cython.longlong]:
    """Order uniquely reproduced source occurrences without caller iteration order."""
    position: object
    if isinstance(use, NumericStackPointerReturn8616):
        assignment = use.assignment
        return (0, assignment.block_addr, assignment.instruction_index, assignment.instruction_addr, use.path.return_addr)
    position = _use_position(use)
    if position is None:
        return (2, 0, 0, 0, 0)
    return (1, position.block_addr, position.instruction_index, position.callsite_addr, position.target_addr)


def _capture_uses_current_8616(
    source: IRFunctionArtifact,
    uses: tuple[EntryStackPointerUse8616, ...],
    context: ScopedCallStackContext8616 | None,
    caller: Real16InvocationDomain8616 | None,
) -> cython.bint:
    """Group only identical-source scoped uses within this capture observation."""
    if len(uses) > 1 and type(context) is ScopedCallStackContext8616 and type(caller) is Real16InvocationDomain8616:
        results = tuple(use.result for use in uses if type(use) is ScopedCallPositionAuthority8616
                        and use.result.context is context and use.result.artifact is source)
        if len(results) == len(uses):
            return scoped_capture_positions_current_8616(source, caller, context, results)
    return all(_use_is_current(source, use, context, caller) for use in uses)


@cython.ccall
def _use_is_current(
    source: IRFunctionArtifact,
    use: EntryStackPointerUse8616,
    scoped_context: ScopedCallStackContext8616 | None,
    scoped_caller_scope: Real16InvocationDomain8616 | None,
) -> cython.bint:
    """Delegate current authority to the owning source proof, never the marker."""
    if isinstance(use, NumericStackPointerReturn8616):
        current = prove_numeric_stack_pointer_return_8616(source, use.assignment.block_addr, use.path.return_addr)
        return current == use
    if isinstance(use, ScopedCallPositionAuthority8616):
        return use.is_current_for(source, scoped_context=scoped_context,
                                  scoped_caller_scope=scoped_caller_scope)
    if not isinstance(use, CallStackPosition8616):
        return False
    return call_stack_position_is_current_8616(source, use)


def _retained_uses(captures: list[c.CAssignment]) -> tuple[EntryStackPointerUse8616, ...] | None:
    """Admit at most one explicit owned marker, preserving every prior consumer."""
    if not captures:
        return ()
    if len(captures) != 1:
        return None
    marker = captures[0].tags[_CAPTURE_TAG]
    if not isinstance(marker, EntryStackPointerCapture8616) or not isinstance(marker.uses, tuple):
        return None
    if not all(isinstance(use, (NumericStackPointerReturn8616, CallStackPosition8616,
                                ScopedCallPositionAuthority8616)) for use in iter(marker.uses)):
        return None
    return cast(tuple[EntryStackPointerUse8616, ...], marker.uses)


def _replace_expired_capture_use(
    use: ScopedCallPositionAuthority8616, source: IRFunctionArtifact,
    context: ScopedCallStackContext8616, caller: Real16InvocationDomain8616 | None,
) -> ScopedCallPositionAuthority8616:
    """Treat expired coordinates only as a layout constraint on a new, independent solve."""
    old = use.result
    previous = old.context
    if previous is None or old.proof is None or not context.bindings or context.bindings is previous.bindings:
        return use
    if context.chain_artifact is None or context.chain_artifact is not previous.chain_artifact:
        return use
    binding = context.for_callsite(old.proof.callsite_addr)
    fresh = prove_scoped_call_stack_position_8616(
        source, old.block_addr, old.instruction_index, caller,
        None if binding is None else binding.callee_scope, context=context,
    )
    if fresh.failure is not None or fresh.proof != old.proof:
        return use
    return ScopedCallPositionAuthority8616(fresh)


def _reproject_capture_use(
    use: EntryStackPointerUse8616, source: IRFunctionArtifact, context: ScopedCallStackContext8616,
    caller: Real16InvocationDomain8616 | None,
) -> EntryStackPointerUse8616:
    """Replace a stale projection only when both solves prove the same position.

    Keep every other use intact for the ordinary current-source check. Neither
    an old position nor the shared native caller alone authorizes the capture.
    """
    if not isinstance(use, ScopedCallPositionAuthority8616) or use.result.artifact is source:
        return use
    old = use.result
    if old.context is None or caller is not old.caller_scope:
        return use
    if old.context.expired_8616:
        return _replace_expired_capture_use(use, source, context, caller)
    same_bindings = (bool(context.bindings) and context.bindings is old.context.bindings
                     and context.chain_artifact is old.context.chain_artifact)
    # A guarded entry survives semantic regeneration while the source-bound
    # overlays change. Both position proofs below still authenticate their
    # own projection and the live return map.
    same_guard = (context.guarded_entry is not None
                  and context.guarded_entry is old.context.guarded_entry
                  and context.chain_artifact is old.context.chain_artifact)
    if not (same_bindings or same_guard or old.context.same_declared_path(context)):
        return use
    if old.proof is None or old.position_for(old.caller_scope, old.callee_scope) != old.proof:
        return use
    fresh = prove_scoped_call_stack_position_8616(
        source, old.block_addr, old.instruction_index, caller, old.callee_scope, context=context,
    )
    if fresh.failure is not None or fresh.proof != old.proof:
        return use
    return ScopedCallPositionAuthority8616(fresh)


def prepare_entry_stack_pointer_capture_8616(
    codegen: object, source: IRFunctionArtifact, uses: Iterable[EntryStackPointerUse8616],
    *, preferred_tmp_id: cython.longlong = -1,
    scoped_context: ScopedCallStackContext8616 | None = None,
    scoped_caller_scope: Real16InvocationDomain8616 | None = None,
) -> EntryStackPointerCaptureResult8616 | None:
    """Share one dominating capture only after all retained and requested uses reprove.

    An empty request observes an existing capture but never creates one. Adding
    a second consumer extends the canonical use census without a second write
    or local variable. Invalidating either consumer invalidates reuse for both.
    Scoped uses revalidate only under the offered binding context and caller
    domain — omitting either keeps every retained scoped use unproven and
    refuses the capture.
    """
    uses = tuple(uses)
    function = cast(_CodegenCapture8616, codegen).cfunc
    if function is None:
        return None if not uses else EntryStackPointerCaptureResult8616(
            None, 0, False, EntryStackPointerCaptureFailure8616.NO_ENTRY_SEQUENCE,
        )
    nodes = tuple(_iter_c_nodes_deep_8616(function.statements))
    captures = [node for node in iter(nodes) if isinstance(node, c.CAssignment) and _CAPTURE_TAG in node.tags]
    if not captures and not uses:
        return None
    if operator.ne(function.addr, source.function_addr):
        return EntryStackPointerCaptureResult8616(None, 0, False, EntryStackPointerCaptureFailure8616.FUNCTION_SCOPE_MISMATCH)
    if not _published_source_is_current_8616(codegen, source):
        return EntryStackPointerCaptureResult8616(None, 0, False, EntryStackPointerCaptureFailure8616.SOURCE_CHANGED)
    retained = _retained_uses(captures)
    if retained is None:
        return EntryStackPointerCaptureResult8616(None, 0, False, EntryStackPointerCaptureFailure8616.INVALID_CAPTURE)
    combined_uses = {*retained, *uses}
    if scoped_context is not None:
        combined_uses = {_reproject_capture_use(use, source, scoped_context, scoped_caller_scope)
                         for use in combined_uses}
    if not combined_uses or not _capture_uses_current_8616(
            source, tuple(combined_uses), scoped_context, scoped_caller_scope):
        return EntryStackPointerCaptureResult8616(None, 0, False, EntryStackPointerCaptureFailure8616.SOURCE_CHANGED)
    combined = tuple(sorted(combined_uses, key=_use_order))
    marker = EntryStackPointerCapture8616(function.addr, combined)
    value, changed, failure = _prepare_entry_capture(
        codegen, function, nodes, captures, marker, preferred_tmp_id)
    if value is not None and changed:
        function.refresh()
    if value is not None and failure is None:
        cast(_CodegenCapture8616, codegen)._inertia_last_entry_capture_marker_8616 = marker
    return EntryStackPointerCaptureResult8616(value, changed, True, failure)


def _esp_revalidate_probe_8616(reason: object) -> None:
    """Dump one capture-revalidation refusal cause when diagnostics are on."""
    path = os.environ.get("INERTIA_DEBUG_PASS_TIMES")
    if path:
        with open(path, "a") as stream:
            stream.write(f"[pass] ESP {reason}\n")


def revalidate_entry_stack_pointer_capture_8616(
    codegen: object, source: IRFunctionArtifact,
    *,
    scoped_context: ScopedCallStackContext8616 | None = None,
    scoped_caller_scope: Real16InvocationDomain8616 | None = None,
    preferred_tmp_id: cython.longlong = -1,
) -> EntryStackPointerCaptureObservation8616 | None:
    """Observe the capture, or re-publish it from this owner's own record.

    Regeneration rebuilds the structured tree and drops the published capture
    assignment together with its tag; the pure observer then reports None and
    the unowned-SP gate refuses reads the capture actually owns. When this
    owner previously published a capture for the identical function and the
    current source is unchanged, the retained marker (function + ordered
    proof uses) re-authorizes one fresh publication through the same
    ``prepare`` contract — never a new proof, never a guess.
    """
    observed = observe_entry_stack_pointer_capture_8616(
        codegen, source, scoped_context=scoped_context, scoped_caller_scope=scoped_caller_scope)
    if observed is not None:
        return observed
    _esp_revalidate_probe_8616("observe-none")
    function = cast(_CodegenCapture8616, codegen).cfunc
    if function is None or operator.ne(function.addr, source.function_addr):
        return None
    try:
        marker = cast(_CodegenCapture8616, codegen)._inertia_last_entry_capture_marker_8616
    except AttributeError:
        marker = None
    if not isinstance(marker, EntryStackPointerCapture8616) or operator.ne(marker.function_addr, function.addr):
        _esp_revalidate_probe_8616("marker-missing")
        return None
    if not _published_source_is_current_8616(codegen, source):
        _esp_revalidate_probe_8616("source-not-current")
        return None
    republished = prepare_entry_stack_pointer_capture_8616(
        codegen, source, marker.uses,
        scoped_context=scoped_context, scoped_caller_scope=scoped_caller_scope,
        preferred_tmp_id=preferred_tmp_id)
    reason = republished.failure if republished is not None else None
    published = republished is not None and republished.value is not None
    _esp_revalidate_probe_8616(f"republish failure={reason} value={published}")
    if republished is None or republished.failure is not None or republished.value is None:
        return None
    return observe_entry_stack_pointer_capture_8616(
        codegen, source, scoped_context=scoped_context, scoped_caller_scope=scoped_caller_scope)


@dataclasses.dataclass(frozen=True, )
class EntryStackPointerCaptureObservation8616:
    """Pure validated view for consumers that must never materialize or repair."""

    assignment: c.CAssignment
    value: c.CVariable
    uses: tuple[EntryStackPointerUse8616, ...]


def observe_entry_stack_pointer_capture_8616(
    codegen: object, source: IRFunctionArtifact,
    *,
    scoped_context: ScopedCallStackContext8616 | None = None,
    scoped_caller_scope: Real16InvocationDomain8616 | None = None,
) -> EntryStackPointerCaptureObservation8616 | None:
    """Reprove the current source and real capture without modifying either.

    Retained scoped uses revalidate only under the offered binding context
    and caller domain; without both a capture carrying scoped evidence
    observes as unproven.
    """
    function = cast(_CodegenCapture8616, codegen).cfunc
    if function is None or operator.ne(function.addr, source.function_addr) or not _published_source_is_current_8616(codegen, source):
        return None
    captures = [node for node in builtins.iter(_iter_c_nodes_deep_8616(function.statements))
                if isinstance(node, c.CAssignment) and _CAPTURE_TAG in node.tags]
    uses = _retained_uses(captures)
    if (len(captures) != 1 or not uses or not _capture_uses_current_8616(
            source, tuple(uses), scoped_context, scoped_caller_scope)):
        return None
    expected = runtime_gp_state_expr_8616("sp", codegen=codegen, function_addr=function.addr)
    if expected is None:
        return None
    value = _existing_capture_value_8616(function, captures[0], expected)
    if value is None:
        return None
    return EntryStackPointerCaptureObservation8616(captures[0], value, uses)
