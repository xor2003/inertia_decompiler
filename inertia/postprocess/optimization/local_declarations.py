# cython: language_level=3, infer_types=True
"""Layer: Rewrite/Postprocess cleanup.

Responsibility: canonicalize declarations and retire DCE-proven unused declarations.
Consumes already-proven IR, alias, widening, typed, and structuring facts.
Do not recover new semantics, storage identity, types, call signatures, control flow, or facts from rendered text, COD, source, or CLI/reporting evidence here.
Consumes already-proven stack identity and type surfaces. This module may remove only
declaration duplicates with identical BP-relative storage, name, size, and type.
It may also retire declaration-only entries whose authoritative DCE keys have
no remaining body or argument references. Names alone never prove dead storage.
Unreferenced fixed scalar declarators may be retired after a complete body and
parameter inventory; opaque code, unknown types and uncertain aliases are kept.
It may also declare one temporary for a segmented-access offset whose rendered
text exceeds the target compiler's macro-argument budget; that temporary is a
name for an already-proven address expression and moves no effect. The carrier
cleanup in ``trivial_copy`` runs that naming after folding copy carriers.
It must not merge expressions, infer alias/type facts, or repair rendered C text.

Dynamic boundary: the codegen and C AST objects cross a third-party angr
boundary; dynamic access is restricted to that boundary.
"""

from __future__ import annotations

import dataclasses
import logging
import operator
import os
import sys
from collections.abc import Callable
from enum import StrEnum
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimTypeBool, SimTypeChar, SimTypeFloat, SimTypeInt, SimTypeNum
from angr.sim_variable import SimRegisterVariable, SimStackVariable, SimTemporaryVariable

from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.lowering.runtime_segment_access import (
    WRITING_UNARY_OPS_8616,
    is_runtime_segment_load_helper_8616,
    offset_expression_is_pure_8616,
)

_DeclarationKey8616 = tuple[str, int | str]
_UNIFIED_ENTRY_ARITY_8616: cython.longlong = 2

# MS C 5.1 stops with `C1056: compiler limit : out of macro expansion space` on a
# `SEG_U8` whose offset argument renders to 249 characters; 192 characters still
# compile (struct_value_abi@msc51, 2026-12-08). The runtime macros repeat every
# argument inside their body, so the argument text itself spends the budget.
SEGMENT_ARGUMENT_RENDER_LIMIT_8616: int = 120

# Position of the offset in a segmented-access helper: `SEG_U*(segment, offset)`.
_OFFSET_INDEX_8616: int = 1

# Operators whose right operand may not be evaluated at all.
_CONDITIONAL_BINARY_OPS_8616: frozenset[str] = frozenset({"LogicalAnd", "LogicalOr"})
_LOOP_NODE_NAMES_8616: frozenset[str] = frozenset({"CWhileLoop", "CDoWhileLoop", "CForLoop"})
_SWITCH_NODE_NAMES_8616: frozenset[str] = frozenset({"CSwitchCase", "CIncompleteSwitchCase"})
_NAMING_STATS_ATTR_8616 = "_inertia_segment_offset_naming_stats_8616"


class SegmentOffsetNamingRefusal8616(StrEnum):
    """Typed reason a long segmented-access offset was left in place."""

    IMPURE_OFFSET = "impure_offset"
    CALL_IN_STATEMENT = "call_in_statement"
    CONDITIONAL_STATEMENT = "conditional_statement"
    NESTED_ASSIGNMENT = "nested_assignment"
    UNTYPED_OFFSET = "untyped_offset"
    WRITE_IN_STATEMENT = "write_in_statement"


@dataclasses.dataclass(frozen=True, )
class SegmentOffsetNamingStats8616:
    """Closed evidence account of one offset-naming pass over one function.

    ``access_count`` counts the segmented-access calls visited and
    ``candidate_count`` those whose offset renders at or over the limit; every
    candidate ends as one named offset or as one typed refusal.
    ``failure_count`` is set when the pass was interrupted. ``closed`` holds
    only when the account balances and nothing failed.
    """

    access_count: int = 0
    candidate_count: int = 0
    named_count: int = 0
    refusal_reasons: tuple[tuple[str, int], ...] = ()
    failure_count: int = 0

    @property
    def refused_count(self) -> int:
        """Return the number of candidates refused with a typed reason."""
        return sum(count for _reason, count in iter(self.refusal_reasons))

    @property
    def closed(self) -> cython.bint:
        """Return True when every candidate is accounted for and nothing failed."""
        return bool(
            self.candidate_count == self.named_count + self.refused_count and not self.failure_count
        )


@cython.ccall
def _declaration_entry_keys_8616(
    entry: object, key_of: Callable[[structured_c.CVariable], _DeclarationKey8616],
) -> object:
    """Read exact keys from an angr variable or unified declaration entry."""
    candidate: object
    if isinstance(entry, structured_c.CVariable):
        return frozenset({key_of(entry)})
    if not isinstance(entry, (set, list, tuple)) or not entry:
        return None
    keys: set[_DeclarationKey8616] = set()
    for candidate in entry:
        if not isinstance(candidate, tuple) or operator.ne(len(candidate), _UNIFIED_ENTRY_ARITY_8616):
            return None
        cvar = candidate[0]
        if not isinstance(cvar, structured_c.CVariable):
            return None
        keys.add(key_of(cvar))
    return frozenset(keys)


@cython.ccall
def _declaration_maps_8616(codegen: object) -> tuple[object, object]:
    """Read optional third-party declaration maps without inventing surfaces."""
    cfunc: object
    try:
        cfunc = cast(_CodegenLike, codegen).cfunc
    except AttributeError:
        return None, None
    if cfunc is None:
        return None, None
    try:
        variables = cfunc.variables_in_use
    except AttributeError:
        variables = None
    try:
        unified = cfunc.unified_local_vars
    except AttributeError:
        unified = None
    return variables, unified


@cython.ccall
def prune_dce_proven_declarations_8616(
    codegen: object,
    *,
    dead_keys: object,
    key_of: Callable[[structured_c.CVariable], _DeclarationKey8616],
) -> cython.bint:
    """Consume DCE deletion keys after all surviving references are excluded."""
    entry: object
    mapping: object
    variable: object
    if not dead_keys:
        return False
    changed = False
    for mapping in _declaration_maps_8616(codegen):
        if not isinstance(mapping, dict):
            continue
        for variable, entry in tuple(mapping.items()):
            keys = _declaration_entry_keys_8616(entry, key_of)
            if keys and keys <= dead_keys:
                del mapping[variable]
                changed = True
    return changed

class _CFunctionLike(Protocol):
    """Third-party C function fields that own emitted local declarations."""

    variables_in_use: object
    unified_local_vars: object
    statements: object
    arg_list: object


class _CodegenLike(Protocol):
    """Third-party structured-codegen surface used by declaration cleanup."""

    cfunc: _CFunctionLike | None


@cython.ccall
def _scalar_declaration_nodes_8616(entry: object) -> object:
    """Accept only complete, fixed scalar declarators without initializer code."""
    item: object
    node: object
    if isinstance(entry, structured_c.CVariable):
        nodes = (entry,)
    elif isinstance(entry, (set, list, tuple)) and entry:
        collected: list[structured_c.CVariable] = []
        for item in entry:
            if not isinstance(item, tuple) or len(item) != 2 or not isinstance(item[0], structured_c.CVariable):
                return None
            if operator.ne(item[1], item[0].variable_type):
                return None
            collected.append(item[0])
        nodes = tuple(collected)
    else:
        return None
    for node in nodes:
        value_type = node.variable_type
        if not isinstance(value_type, (SimTypeBool, SimTypeChar, SimTypeFloat, SimTypeInt, SimTypeNum)):
            return None
        try:
            size = value_type.size
        except (ValueError, TypeError):
            return None
        if not isinstance(size, int) or size <= 0:
            return None
    return nodes


def _declaration_references_8616(
    cfunc: _CFunctionLike,
) -> object:
    """Collect complete body/parameter references, keeping opaque code unknown."""
    identity: object
    node: object
    root: object
    from inertia.postprocess.decompiler_postprocess_utils import _iter_c_nodes_deep_8616
    from inertia.semantics.alias_query import describe_alias_storage

    try:
        arguments = cfunc.arg_list
        body = cfunc.statements
    except AttributeError:
        return None
    if not isinstance(arguments, (list, tuple)) or not isinstance(body, structured_c.CConstruct):
        return None
    if any(not isinstance(argument, structured_c.CConstruct) for argument in iter(arguments)):
        return None
    variables: set[cython.longlong] = set()
    storage: set[tuple[object, ...]] = set()
    any_reference = False
    unknown_storage = False
    for root in (body, *tuple(arguments)):
        for node in _iter_c_nodes_deep_8616(root):
            if isinstance(node, (structured_c.CDirtyExpression, structured_c.CDirtyStatement)):
                return None
            if isinstance(node, structured_c.CVariable):
                any_reference = True
                variables.add(id(node.variable))
                variables.add(id(node.unified_variable))
                identity = describe_alias_storage(node).identity
                if identity is None:
                    unknown_storage = True
                else:
                    storage.add(identity)
    return variables, storage, any_reference, unknown_storage


def prune_unreferenced_scalar_declarations_8616(codegen: _CodegenLike) -> cython.bint:
    """Retire pure scalar declaration metadata after complete use exclusion.

    Parameters, body references and alias-equivalent storage remain declared.
    Arrays, pointer declarators, unknown types and opaque code remain unchanged.
    This changes no statements and derives no machine storage identity.
    """
    cfunc: object
    nodes: object
    references: object
    entry: object
    mapping: object
    variable: object
    from inertia.semantics.alias_query import describe_alias_storage

    cfunc = codegen.cfunc
    if cfunc is None:
        return False
    references = _declaration_references_8616(cfunc)
    if references is None:
        return False
    variables, storage, any_reference, unknown_storage = references
    changed = False
    for mapping in _declaration_maps_8616(codegen):
        if not isinstance(mapping, dict):
            continue
        for variable, entry in tuple(mapping.items()):
            if not isinstance(variable, (SimRegisterVariable, SimStackVariable)) or id(variable) in variables:
                continue
            nodes = _scalar_declaration_nodes_8616(entry)
            if nodes is None or unknown_storage:
                continue
            identities = tuple(describe_alias_storage(node).identity for node in iter(nodes))
            if any(identity in storage or (identity is None and any_reference) for identity in iter(identities)):
                continue
            del mapping[variable]
            changed = True
    return changed


@cython.ccall
def _stack_declaration_identity(
    variable: object,
    cvar: object,
) -> object:
    """Return exact physical and emitted-name identity for one stack declaration."""
    if not isinstance(variable, SimStackVariable):
        return None
    if not isinstance(cvar, structured_c.CVariable):
        return None
    if not isinstance(variable.offset, int) or not isinstance(variable.size, int):
        return None
    return (variable.base, variable.offset, variable.size, cvar.name)


@cython.ccall
def _unified_stack_declaration_identity(variable: object) -> object:
    """Return exact physical identity for one named unified stack declaration."""
    if not isinstance(variable, SimStackVariable):
        return None
    if not isinstance(variable.offset, int) or not isinstance(variable.size, int):
        return None
    if not isinstance(variable.name, str) or not variable.name:
        return None
    return (variable.base, variable.offset, variable.size, variable.name)


@cython.ccall
def _unified_declaration_types(entries: object) -> object:
    """Return the complete declared type set or refuse malformed angr entries."""
    entry: object
    if not isinstance(entries, (list, set, tuple)):
        return None
    types: list[object] = []
    for entry in entries:
        if not isinstance(entry, tuple) or operator.ne(len(entry), _UNIFIED_ENTRY_ARITY_8616):
            return None
        types.append(entry[1])
    try:
        return frozenset(types)
    except TypeError:
        return None


@cython.ccall
def _dedupe_variables_in_use_8616(cfunc: _CFunctionLike, debug: cython.bint) -> cython.bint:
    """Drop duplicate variables_in_use entries sharing identity and C type."""
    canonical: object
    identity: object
    cvar: object
    variable: object
    variables_in_use = cfunc.variables_in_use
    if not isinstance(variables_in_use, dict):
        return False
    changed = False
    canonical_by_identity: dict[tuple[object, ...], structured_c.CVariable] = {}
    for variable, cvar in tuple(variables_in_use.items()):
        identity = _stack_declaration_identity(variable, cvar)
        if identity is None:
            continue
        if debug:
            print(
                "[local-declaration] "
                f"surface=variables_in_use identity={identity!r} type={cvar.variable_type!r} "
                f"variable={variable!r} unified={cvar.unified_variable!r}",
                file=sys.stderr,
                flush=True,
            )
        canonical = canonical_by_identity.get(identity)
        if canonical is None:
            canonical_by_identity[identity] = cvar
            continue
        if operator.ne(cvar.variable_type, canonical.variable_type):
            continue
        del variables_in_use[variable]
        changed = True
    return changed


@cython.ccall
def _dedupe_unified_local_vars_8616(cfunc: _CFunctionLike, debug: cython.bint) -> cython.bint:
    """Drop duplicate unified_local_vars entries sharing identity and types."""
    canonical_types: object
    declared_types: object
    identity: object
    entries: object
    variable: object
    unified_local_vars = cfunc.unified_local_vars
    if not isinstance(unified_local_vars, dict):
        return False
    changed = False
    canonical_unified: dict[tuple[object, ...], frozenset[object]] = {}
    for variable, entries in tuple(unified_local_vars.items()):
        identity = _unified_stack_declaration_identity(variable)
        declared_types = _unified_declaration_types(entries)
        if identity is None or declared_types is None:
            continue
        if debug:
            print(
                "[local-declaration] "
                f"surface=unified_local_vars identity={identity!r} types={declared_types!r} "
                f"variable={variable!r}",
                file=sys.stderr,
                flush=True,
            )
        canonical_types = canonical_unified.get(identity)
        if canonical_types is None:
            canonical_unified[identity] = declared_types
            continue
        if operator.ne(declared_types, canonical_types):
            continue
        del unified_local_vars[variable]
        changed = True
    return changed


@cython.ccall
def dedupe_equivalent_stack_local_declarations_8616(codegen: _CodegenLike) -> cython.bint:
    """Remove only exact duplicate stack declarations with equivalent C types."""
    cfunc: object
    cfunc = codegen.cfunc
    if cfunc is None:
        return False

    debug = os.environ.get("INERTIA_DEBUG_LOCAL_DECLARATIONS") == "1"
    changed = _dedupe_variables_in_use_8616(cfunc, debug)
    return _dedupe_unified_local_vars_8616(cfunc, debug) or changed


class _OffsetNodeLike(Protocol):
    """Third-party structured-C node surface a segmented-access offset exposes."""

    @property
    def type(self) -> object:
        """Return the node's type; its ``size`` is in bits."""
        ...

    def c_repr(self) -> str:
        """Return the rendered C text of the node."""
        ...


class _VariableManagerLike(Protocol):
    """Third-party variable manager surface: the type registration of one variable."""

    def set_variable_type(self, variable: object, variable_type: object) -> None:
        """Bind one variable to the type its emitted declaration shows."""
        ...


class _NamingFunctionLike(Protocol):
    """Third-party C function surface the offset naming registers its carriers in."""

    variables_in_use: dict[object, object]
    variable_manager: _VariableManagerLike


@cython.ccall
def _segment_accesses_8616(
    statement: object,
) -> tuple[tuple[structured_c.CFunctionCall, _OffsetNodeLike], ...]:
    """Return the ``(call, offset)`` pair of every segmented access in one statement."""
    node: object
    call: structured_c.CFunctionCall
    args: object
    found: list[tuple[structured_c.CFunctionCall, _OffsetNodeLike]] = []
    for node in _iter_c_nodes_deep_8616(statement):
        if not is_runtime_segment_load_helper_8616(node):
            continue
        call = cast(structured_c.CFunctionCall, node)
        args = call.args
        if not isinstance(args, list) or len(args) <= _OFFSET_INDEX_8616:
            continue
        found.append((call, cast(_OffsetNodeLike, args[_OFFSET_INDEX_8616])))
    return tuple(found)


@cython.ccall
def _offset_is_long_8616(offset: _OffsetNodeLike) -> cython.bint:
    """Return whether one offset renders at or over the compiler's macro-argument budget."""
    return len(offset.c_repr()) >= SEGMENT_ARGUMENT_RENDER_LIMIT_8616


@cython.ccall
def _statement_naming_refusal_8616(statement: object) -> SegmentOffsetNamingRefusal8616 | None:
    """Return why no offset of one assignment may be named, or None.

    A call or an increment in the assignment may write what a hoisted offset
    reads before the assignment's own store, and a conditional operator means
    the offset is not always evaluated. Each leaves every offset of the
    statement in place.
    """
    node: object
    for node in _iter_c_nodes_deep_8616(statement):
        if node is statement:
            continue
        if isinstance(node, structured_c.CFunctionCall) and not is_runtime_segment_load_helper_8616(node):
            return SegmentOffsetNamingRefusal8616.CALL_IN_STATEMENT
        if isinstance(node, structured_c.CITE) or (
            isinstance(node, structured_c.CBinaryOp) and str(node.op) in _CONDITIONAL_BINARY_OPS_8616
        ):
            return SegmentOffsetNamingRefusal8616.CONDITIONAL_STATEMENT
        if isinstance(node, structured_c.CAssignment):
            return SegmentOffsetNamingRefusal8616.NESTED_ASSIGNMENT
        if isinstance(node, structured_c.CUnaryOp) and str(node.op) in WRITING_UNARY_OPS_8616:
            return SegmentOffsetNamingRefusal8616.WRITE_IN_STATEMENT
    return None


@dataclasses.dataclass
class _SegmentOffsetNamingWalk8616:
    """State of one offset-naming walk over a structured C function.

    The codegen and function cross a dynamic third-party angr boundary: the
    function is typed by the ``_NamingFunctionLike`` protocol and attribute
    access on the codegen stays on that boundary. The class is a plain dataclass
    with plain methods: a fast-call method needs an extension type, and the walk
    is one pass over a function's statements.
    """

    codegen: object
    cfunc: _NamingFunctionLike
    debug: bool
    next_tmp_id: int = 0
    access_count: int = 0
    candidate_count: int = 0
    named_count: int = 0
    refusals: dict[str, int] = dataclasses.field(default_factory=dict)
    seen_statement_lists: set[int] = dataclasses.field(default_factory=set)

    def refuse(self, reason: SegmentOffsetNamingRefusal8616) -> None:
        """Account one candidate left in place with its typed reason."""
        self.refusals[reason.value] = operator.add(self.refusals.get(reason.value, 0), 1)
        if self.debug:
            logging.getLogger(__name__).warning("[segment-offset-naming] refused %s", reason.value)

    def name_offset(self, offset: _OffsetNodeLike) -> object:
        """Return the carrier that now holds one offset, or None when the offset has no size.

        ``SimType.size`` is in bits; the carrier's size is that in bytes, the unit
        the tree's other temporary carriers use. Its C type is the offset's own type.
        """
        offset_type = offset.type
        size = getattr(offset_type, "size", None)
        if not isinstance(size, int):
            return None
        temporary = SimTemporaryVariable(self.next_tmp_id, operator.floordiv(operator.add(size, 7), 8))
        self.next_tmp_id = operator.add(self.next_tmp_id, 1)
        carrier = structured_c.CVariable(temporary, variable_type=offset_type, codegen=self.codegen)
        self.cfunc.variables_in_use[temporary] = carrier
        self.cfunc.variable_manager.set_variable_type(temporary, offset_type)
        return carrier

    def name_assignment_offsets(self, statement: object) -> list[object]:
        """Return the hoists followed by one assignment, or the assignment alone.

        A named offset is evaluated in the statement right before its
        assignment. Nothing between the two positions can write, because the
        assignment makes no call, writes nothing and evaluates no conditional
        operator.
        """
        accesses = _segment_accesses_8616(statement)
        self.access_count = operator.add(self.access_count, len(accesses))
        long_accesses: list[tuple[structured_c.CFunctionCall, _OffsetNodeLike]] = []
        for access, offset in accesses:
            if _offset_is_long_8616(offset):
                long_accesses.append((access, offset))
        if not long_accesses:
            return [statement]
        self.candidate_count = operator.add(self.candidate_count, len(long_accesses))
        refusal = _statement_naming_refusal_8616(statement)
        hoists: list[object] = []
        for access, offset in long_accesses:
            if refusal is not None:
                self.refuse(refusal)
            elif not offset_expression_is_pure_8616(offset):
                self.refuse(SegmentOffsetNamingRefusal8616.IMPURE_OFFSET)
            else:
                carrier = self.name_offset(offset)
                if carrier is None:
                    self.refuse(SegmentOffsetNamingRefusal8616.UNTYPED_OFFSET)
                    continue
                access.args[_OFFSET_INDEX_8616] = carrier
                hoists.append(structured_c.CAssignment(carrier, offset, codegen=self.codegen))
                self.named_count = operator.add(self.named_count, 1)
        if not hoists:
            return [statement]
        return [*hoists, statement]

    def walk_statement_list(self, statements: list[object]) -> None:
        """Name the offsets of one statement list from a dynamic boundary: angr structured C."""
        rewritten: list[object] = []
        for statement in tuple(statements):
            rewritten.extend(self.walk_statement(statement))
        if operator.ne(len(rewritten), len(statements)):
            statements[:] = rewritten

    def walk_statement(self, statement: object) -> list[object]:
        """Return the replacement of one statement, descending into nested statement lists.

        Conditions, loop initializers and loop iterators hold no statement
        position in front of them and are not rewritten.
        """
        if isinstance(statement, structured_c.CStatements):
            self.walk_statement_list_once(statement)
            return [statement]
        self.walk_compound_children(statement)
        if isinstance(statement, structured_c.CAssignment):
            return self.name_assignment_offsets(statement)
        return [statement]

    def walk_statement_list_once(self, block: structured_c.CStatements) -> None:
        """Name the offsets of one statement list this walk has not entered yet."""
        statements = block.statements
        list_id = id(statements)
        if list_id not in self.seen_statement_lists:
            self.seen_statement_lists.add(list_id)
            self.walk_statement_list(statements)

    def walk_compound_children(self, statement: object) -> None:
        """Walk the nested statement lists of one compound statement."""
        child: object
        body: object
        if isinstance(statement, structured_c.CIfElse):
            for _condition, child in tuple(statement.condition_and_nodes or ()):
                self.walk_statement(child)
            if statement.else_node is not None:
                self.walk_statement(statement.else_node)
        elif type(statement).__name__ in _LOOP_NODE_NAMES_8616:
            body = getattr(statement, "body", None)
            if body is not None:
                self.walk_statement(body)
        elif type(statement).__name__ in _SWITCH_NODE_NAMES_8616:
            for _case_value, case_body in tuple(getattr(statement, "cases", ()) or ()):
                self.walk_statement(case_body)
            body = getattr(statement, "default", None)
            if body is not None:
                self.walk_statement(body)


def name_long_segmented_access_offsets_8616(codegen: object) -> cython.bint:
    """Name every long segmented-access offset of one function's assignments.

    A runtime segment macro repeats each argument inside its body, and MS C 5.1
    refuses an argument of about 250 characters with ``C1056``. An offset that
    renders at or over ``SEGMENT_ARGUMENT_RENDER_LIMIT_8616`` moves into a fresh
    temporary assigned in the statement right before its assignment. That is
    unobservable only when the offset is pure and its assignment makes no call,
    writes nothing and evaluates no conditional operator; any other candidate
    keeps its place with a typed refusal. Tail validation stays the acceptance
    gate: it reads a location through such a temporary only under the same
    proof.
    ``prune_adjacent_temporary_copy_assignments_8616`` runs this after folding
    copy carriers, which is the last C-AST step both in the postprocess stage
    and in the emission-time cleanup that re-materializes stores.

    Returns True when at least one offset moved. The typed account is published
    on the codegen as ``SegmentOffsetNamingStats8616``; an interrupted pass
    publishes its partial account with ``failure_count`` set, and the original
    exception still propagates.

    Dynamic boundary: the codegen and C AST objects cross a third-party angr
    boundary; dynamic access is restricted to that boundary.
    """
    cfunc: object
    root: object
    identities: list[int]
    cfunc = getattr(codegen, "cfunc", None)
    root = getattr(cfunc, "statements", None)
    if root is None:
        return False
    identities = [
        node.variable.tmp_id
        for node in _iter_c_nodes_deep_8616(root)
        if isinstance(node, structured_c.CVariable) and isinstance(node.variable, SimTemporaryVariable)
    ]
    identities.extend(
        variable.tmp_id
        for variable in iter(getattr(cfunc, "variables_in_use", {}) or {})
        if isinstance(variable, SimTemporaryVariable)
    )
    walk = _SegmentOffsetNamingWalk8616(
        codegen=codegen,
        cfunc=cast(_NamingFunctionLike, cfunc),
        debug=os.environ.get("INERTIA_DEBUG_SEGMENT_OFFSET_NAMING") == "1",
        next_tmp_id=operator.add(max(identities, default=-1), 1),
    )
    interrupted = True
    try:
        walk.walk_statement(root)
        interrupted = False
    finally:
        stats = SegmentOffsetNamingStats8616(
            access_count=walk.access_count,
            candidate_count=walk.candidate_count,
            named_count=walk.named_count,
            refusal_reasons=tuple(
                (reason, count) for reason, count in sorted(walk.refusals.items())
            ),
            failure_count=1 if interrupted else 0,
        )
        setattr(codegen, _NAMING_STATS_ATTR_8616, stats)
        if walk.debug:
            logging.getLogger(__name__).warning("[segment-offset-naming] %r", stats)
    return stats.named_count > 0


__all__ = [
    "SEGMENT_ARGUMENT_RENDER_LIMIT_8616",
    "SegmentOffsetNamingRefusal8616",
    "SegmentOffsetNamingStats8616",
    "dedupe_equivalent_stack_local_declarations_8616",
    "name_long_segmented_access_offsets_8616",
    "prune_dce_proven_declarations_8616",
    "prune_unreferenced_scalar_declarations_8616",
]
