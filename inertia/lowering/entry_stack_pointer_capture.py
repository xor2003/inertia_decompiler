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
import typing
from collections.abc import MutableMapping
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
)
from inertia.ir.core import IRFunctionArtifact
from inertia.ir.real16_invocation_domain import Real16InvocationDomain8616
from inertia.semantics.numeric_stack_pointer_returns import (
    NumericStackPointerReturn8616,
    prove_numeric_stack_pointer_return_8616,
)

from .c_ast_utils import _iter_c_nodes_deep_8616
from .gp_register_state import _record_runtime_gp_global_8616, runtime_gp_state_expr_8616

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

    def __deepcopy__(self, memo: object) -> ScopedCallPositionAuthority8616:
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


EntryStackPointerUse8616 = typing.TypeAliasType("EntryStackPointerUse8616", (
    NumericStackPointerReturn8616
    | CallStackPosition8616
    | ScopedCallPositionAuthority8616
))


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
    uses: object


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



def _capture_is_immutable(root: object, assignment: c.CAssignment) -> cython.bint:
    """Require one dominating definition and no address-taking of the local."""
    node: object
    value = assignment.lhs
    if not isinstance(value, c.CVariable) or not _same_local(value, value):
        return False
    writes = [node for node in builtins.iter(_iter_c_nodes_deep_8616(root))
              if isinstance(node, c.CAssignment) and _same_local(node.lhs, value)]
    if writes != [assignment]:
        return False
    for node in _iter_c_nodes_deep_8616(root):
        # Only the address-of operator takes the local's address. A negation above
        # a call context that branches on a call result merely reads the capture;
        # refusing it there republishes the capture under a new temporary and
        # turns every published context stale.
        if isinstance(node, c.CUnaryOp) and node.op == "Reference" and any(
            _same_local(child, value) for child in builtins.iter(_iter_c_nodes_deep_8616(node))
        ):
            return False
    return True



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



@cython.ccall
def _existing_capture_value_8616(
    function: StackPointerCaptureFunction8616, assignment: c.CAssignment, expected: c.CExpression,
) -> c.CVariable | None:
    """Authenticate the initializer and storage without changing native state."""
    root = function.statements
    marker = assignment.tags[_CAPTURE_TAG]
    if not isinstance(root, c.CStatements) or not root.statements:
        return None
    # The capture must remain a top-level entry-block statement. Sibling
    # lowerings legitimately prepend their own entry-block statements
    # (packed-flags initializers, GP-lane publications) AFTER the capture
    # was published, displacing it off position zero; a capture displaced
    # into a nested body (loop, branch) is conditional evidence and still
    # refuses.
    entry_position = False
    for statement in iter(root.statements):
        if statement is assignment:
            entry_position = True
            break
    if not entry_position:
        return None
    if (not isinstance(marker, EntryStackPointerCapture8616)
            or operator.ne(marker.function_addr, function.addr) or not _same_runtime_read(assignment.rhs, expected)
            or not _capture_is_immutable(root, assignment)):
        return None
    return cast(c.CVariable, assignment.lhs)


def _prepare_entry_capture(
    codegen: object, function: StackPointerCaptureFunction8616, nodes: object,
    captures: object, ordered_proofs: object,
    preferred_tmp_id: cython.longlong = -1,
) -> tuple[c.CVariable | None, cython.longlong, EntryStackPointerCaptureFailure8616 | None]:
    """Verify an existing entry capture or publish one fresh scalar local."""
    expected: object
    value: object
    root = function.statements
    expected = runtime_gp_state_expr_8616("sp", codegen=codegen, function_addr=function.addr)
    if expected is None:
        return None, 0, EntryStackPointerCaptureFailure8616.NO_ENTRY_SEQUENCE
    if captures:
        assignment = captures[0]
        marker = assignment.tags[_CAPTURE_TAG]
        value = _existing_capture_value_8616(function, assignment, expected)
        if value is None or not isinstance(marker, EntryStackPointerCapture8616):
            # A regeneration can leave a stale capture node whose initializer
            # no longer authenticates; that is this owner's own dead
            # publication, so it is removed and a fresh authenticated capture
            # is published in its place instead of refusing forever.
            if not isinstance(root, c.CStatements):
                return None, 0, EntryStackPointerCaptureFailure8616.INVALID_CAPTURE
            stale = set(id(node) for node in iter(captures))
            root.statements = [node for node in iter(root.statements)
                               if id(node) not in stale]
            captures = ()
    if not captures:
        if not isinstance(root, c.CStatement):
            return None, 0, EntryStackPointerCaptureFailure8616.NO_ENTRY_SEQUENCE
        used = {node.variable.tmp_id for node in iter(nodes)
                if isinstance(node, c.CVariable) and isinstance(node.variable, SimTemporaryVariable)}
        used.update(var.tmp_id for var in iter(function.variables_in_use) if isinstance(var, SimTemporaryVariable))
        fresh_id = max(used, default=-1) + 1
        if preferred_tmp_id >= 0 and preferred_tmp_id in used:
            import os as _pt_os

            if _pt_os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
                holders = [
                    node for node in iter(nodes)
                    if isinstance(node, c.CVariable)
                    and isinstance(node.variable, SimTemporaryVariable)
                    and operator.eq(node.variable.tmp_id, preferred_tmp_id)
                ]
                with open(_pt_os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_f:
                    _pt_f.write(
                        "[pass] PT preferred=%d occupied holders=%d shapes=%s used=%s\n"
                        % (preferred_tmp_id, len(holders),
                           tuple(type(h).__name__ for h in holders[:4]),
                           tuple(sorted(used))[:12]))
        if preferred_tmp_id >= 0 and preferred_tmp_id not in used and fresh_id != preferred_tmp_id:
            # Wrapper markers retain the capture identity across regenerations;
            # reusing their recorded temporary id keeps every existing binding
            # current instead of renumbering the capture out from under them.
            fresh_id = preferred_tmp_id
        temporary = SimTemporaryVariable(fresh_id, 2)
        word_type = SimTypeShort(False)
        value = c.CVariable(temporary, variable_type=word_type, codegen=codegen)
        assignment = c.CAssignment(value, expected, codegen=codegen,
                                  tags={_CAPTURE_TAG: EntryStackPointerCapture8616(function.addr, ordered_proofs)})
        if isinstance(root, c.CStatements):
            root.statements = [assignment, *root.statements]
        else:
            function.statements = c.CStatements([assignment, root], codegen=codegen)
        function.variables_in_use[temporary] = value
        assert value.variable_type is not None
        function.variable_manager.set_variable_type(temporary, value.variable_type)
        _record_runtime_gp_global_8616(codegen, "esp")
        changed = 1
    else:
        changed = int(operator.ne(marker.uses, ordered_proofs))
        if changed:
            assignment.tags[_CAPTURE_TAG] = EntryStackPointerCapture8616(function.addr, ordered_proofs)
    return value, changed, None



class _CodegenCapture8616(Protocol):
    """Native codegen boundary retaining its active function declaration."""

    cfunc: StackPointerCaptureFunction8616 | None
    _inertia_vex_ir_artifact: IRFunctionArtifact | None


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


def _retained_uses(captures: object) -> object:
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
    return marker.uses


def prepare_entry_stack_pointer_capture_8616(
    codegen: object, source: IRFunctionArtifact, uses: object,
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
    function: object
    retained: object
    value: object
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
    if not combined_uses or not all(
            _use_is_current(source, use, scoped_context, scoped_caller_scope) for use in iter(combined_uses)):
        return EntryStackPointerCaptureResult8616(None, 0, False, EntryStackPointerCaptureFailure8616.SOURCE_CHANGED)
    combined = tuple(sorted(combined_uses, key=_use_order))
    value, changed, failure = _prepare_entry_capture(
        codegen, function, nodes, captures, combined, preferred_tmp_id)
    if value is not None and changed:
        function.refresh()
    carrier = cast(typing.Any, codegen)
    if value is not None and failure is None:
        for node in builtins.iter(nodes):
            if isinstance(node, c.CAssignment) and _CAPTURE_TAG in node.tags:
                marker = node.tags[_CAPTURE_TAG]
                if isinstance(marker, EntryStackPointerCapture8616):
                    carrier._inertia_last_entry_capture_marker_8616 = marker
                break
    return EntryStackPointerCaptureResult8616(value, changed, True, failure)


def _esp_revalidate_probe_8616(reason: object) -> None:
    """Dump one capture-revalidation refusal cause when diagnostics are on."""
    import os as _esp_os

    if not _esp_os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        return
    try:
        with open(_esp_os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _esp_f:
            _esp_f.write("[pass] ESP %s\n" % (reason,))
    except OSError:
        pass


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
    marker = getattr(cast(typing.Any, codegen), "_inertia_last_entry_capture_marker_8616", None)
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
    _esp_revalidate_probe_8616("republish failure=%s value=%s"
                               % (getattr(getattr(republished, "failure", None), "value", None),
                                  getattr(republished, "value", None) is not None))
    if republished is None or republished.failure is not None or republished.value is None:
        return None
    return observe_entry_stack_pointer_capture_8616(
        codegen, source, scoped_context=scoped_context, scoped_caller_scope=scoped_caller_scope)


@dataclasses.dataclass(frozen=True, )
class EntryStackPointerCaptureObservation8616:
    """Pure validated view for consumers that must never materialize or repair."""

    assignment: c.CAssignment
    value: c.CVariable
    uses: object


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
    expected: object
    function: object
    value: object
    function = cast(_CodegenCapture8616, codegen).cfunc
    if function is None or operator.ne(function.addr, source.function_addr) or not _published_source_is_current_8616(codegen, source):
        return None
    captures = [node for node in builtins.iter(_iter_c_nodes_deep_8616(function.statements))
                if isinstance(node, c.CAssignment) and _CAPTURE_TAG in node.tags]
    uses = _retained_uses(captures)
    if (len(captures) != 1 or not uses or not all(
            _use_is_current(source, use, scoped_context, scoped_caller_scope) for use in iter(uses))):
        return None
    expected = runtime_gp_state_expr_8616("sp", codegen=codegen, function_addr=function.addr)
    if expected is None:
        return None
    value = _existing_capture_value_8616(function, captures[0], expected)
    if value is None:
        return None
    return EntryStackPointerCaptureObservation8616(captures[0], value, uses)
