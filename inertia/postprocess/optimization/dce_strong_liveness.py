# cython: language_level=3, infer_types=True
"""Strong liveness for register-storage assignments after the DCE fixpoint.

Layer: Rewrite/Postprocess cleanup.
Responsibility: remove pure register-storage assignments that no retained
statement reads, transitively, when the ordinary ladder kept them only because a
register-backed left side may carry an architectural boundary effect. The ladder
counts a read wherever one appears, so a chain of pure carriers that only reads
itself (a packed-FLAGS recomputation with its bit carriers) survives the fixpoint
although no condition, call, return, or memory write consumes it. This module
seeds liveness at the reads of every non-candidate statement and propagates it
backward through the candidates.
Consumes already-proven IR, alias, widening, typed, and structuring facts.
Do not recover new semantics, storage identity, types, call signatures, control
flow, or facts from rendered text, COD, source, or CLI/reporting evidence here.

Owned proof contract:
- Eligible storage is a register no caller can observe: the status-flags register
  (``inertia.validation.tail_validation`` ignores non-live flag churn and records
  a removed flags write as a precision improvement) or a register offset outside
  the architecture register file. General-purpose and segment registers stay
  with the ladder.
- Storage identity is the emitted local: every SSA version unified into one
  emitted variable shares one key, so a read through a sibling version keeps a
  definition alive.
- A right side must be a pure local value by the owning DCE classifier. A
  protected, address-taken, or destination-reading assignment is refused.
- Opaque machine-level statements (dirty, unsupported, AIL, VEX call) refuse the
  whole scan: their implicit reads cannot be censused. A dirty expression with
  storage provenance refuses the status-flags candidates.
- A call without the Lowering-owned proof that its callee reads no status flags
  refuses the status-flags candidates: an implicit status input keeps the chain.
- Stack and temporary assignments are never removed here. They are roots; the
  ordinary fixpoint removes them once their readers are gone.
"""

from __future__ import annotations

import builtins
import dataclasses
import operator
from collections import deque
from collections.abc import Iterator, Mapping
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_variable import SimRegisterVariable

from inertia.lowering.packed_flags_calls import (
    call_has_no_implicit_status_inputs_8616,
    flag_artifact_for_structured_root_8616,
)

__all__ = ["DceStrongLivenessStats8616", "prune_dead_register_carriers_8616"]

# Machine-level statements whose implicit register and flag reads are not C nodes.
_OPAQUE_STATEMENTS_8616: tuple[type, ...] = (
    structured_c.CDirtyStatement,
    structured_c.CUnsupportedStatement,
    structured_c.CAILBlock,
    structured_c.CVEXCCallExpression,
)
_ADDRESS_OPERATORS_8616: frozenset[str] = frozenset({"Reference", "AddressOf"})


@dataclasses.dataclass(frozen=True)
class DceStrongLivenessStats8616:
    """Closed evidence counters for one strong-liveness scan.

    Raw facts are the register-storage assignments in the tree, normalized facts
    the candidates (eligible storage, unprotected, not address-taken, pure right
    side), classified facts the candidates the read census judged live or dead,
    materialized facts the assignments removed, and refused facts the raw facts
    kept for a stated reason. A failure is a scan refused as a whole.
    """

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    live_count: cython.longlong = 0
    refused_count: cython.longlong = 0
    failure_count: cython.longlong = 0

    @property
    def changed(self) -> cython.bint:
        """Return whether at least one dead assignment was removed."""
        return self.materialized_count > 0

    @property
    def closed(self) -> cython.bint:
        """Return whether every raw fact was removed, judged live, or refused."""
        return bool(
            operator.eq(self.raw_fact_count, self.normalized_fact_count + self.refused_count)
            and operator.eq(self.normalized_fact_count, self.classified_fact_count)
            and operator.eq(self.classified_fact_count, self.live_count + self.materialized_count)
            and self.failure_count == 0
        )

    def merge(self, other: DceStrongLivenessStats8616) -> DceStrongLivenessStats8616:
        """Combine deterministic counters from consecutive scans of one DCE run."""
        return DceStrongLivenessStats8616(
            raw_fact_count=self.raw_fact_count + other.raw_fact_count,
            normalized_fact_count=self.normalized_fact_count + other.normalized_fact_count,
            classified_fact_count=self.classified_fact_count + other.classified_fact_count,
            materialized_count=self.materialized_count + other.materialized_count,
            live_count=self.live_count + other.live_count,
            refused_count=self.refused_count + other.refused_count,
            failure_count=self.failure_count + other.failure_count,
        )


class _DceRunBoundary8616(Protocol):
    """Owned DCE run surface that strong liveness consumes."""

    root: object
    codegen: object
    protected: object
    pruned_decl_keys: set[object]

    def _iter_statement_blocks(self, root: object) -> Iterator[object]: ...

    def _iter_with_root(self, node: object) -> Iterator[object]: ...

    def _var_key(self, node: structured_c.CVariable) -> tuple[str, int | str]: ...

    def _node_key(self, node: object) -> object: ...

    def _collect_stmt_reads(self, stmt: object) -> object: ...

    def _expr_is_pure_local_value_8616(self, expr: object) -> cython.bint: ...

    def _dirty_has_storage_provenance_8616(self, node: object) -> cython.bint: ...


class _ArchBoundary8616(Protocol):
    """Third-party architecture register map consumed at the boundary."""

    registers: Mapping[str, tuple[cython.longlong, cython.longlong]]


class _ProjectBoundary8616(Protocol):
    """Third-party project field holding the architecture."""

    arch: _ArchBoundary8616


@dataclasses.dataclass(frozen=True)
class _RegisterBoundary8616:
    """One architecture's facts deciding which register storage no caller can observe."""

    architectural_offsets: frozenset[int]
    flags_offset: int | None


@dataclasses.dataclass(frozen=True)
class _TreeScan8616:
    """One census of the structured tree that strong liveness consumes."""

    storage_by_value_key: dict[object, set[object]]
    address_taken: set[object]
    opaque: cython.bint
    flags_opaque: cython.bint
    unproven_call: cython.bint


@dataclasses.dataclass(frozen=True)
class _CandidateCensus8616:
    """Register-storage assignments split into candidates and refused facts."""

    candidates: list[object]
    defs_by_key: dict[object, list[object]]
    raw_fact_count: cython.longlong
    refused_count: cython.longlong


@cython.ccall
def _register_boundary_8616(project: object) -> _RegisterBoundary8616 | None:
    """Read the architecture register map; an unreadable map yields no facts."""
    registers: object
    entry: object
    flags_entry: object
    offsets: set[int] = set()
    try:
        registers = cast(_ProjectBoundary8616, project).arch.registers
        for _name in builtins.iter(registers):
            entry = registers[_name]
            if not isinstance(entry, tuple) or len(entry) < 2:
                return None
            offsets.add(int(entry[0]))
        flags_entry = registers.get("flags")
    except (AttributeError, KeyError, TypeError, ValueError):
        return None
    flags_offset: int | None = flags_entry[0] if isinstance(flags_entry, tuple) and flags_entry else None
    if flags_offset is not None and not isinstance(flags_offset, int):
        flags_offset = None
    return _RegisterBoundary8616(frozenset(offsets), flags_offset)


@cython.ccall
def _register_storage_8616(lhs: object) -> SimRegisterVariable | None:
    """Return the direct or unified register storage of one assignment left side."""
    unified: object
    if not isinstance(lhs, structured_c.CVariable):
        return None
    if isinstance(lhs.variable, SimRegisterVariable):
        return lhs.variable
    unified = lhs.unified_variable
    return unified if isinstance(unified, SimRegisterVariable) else None


@cython.ccall
def _storage_is_unobservable_8616(variable: SimRegisterVariable, boundary: _RegisterBoundary8616) -> cython.bint:
    """Return whether no caller can observe a write to this register storage."""
    reg = variable.reg
    if not isinstance(reg, int):
        return False
    if boundary.flags_offset is not None and operator.eq(reg, boundary.flags_offset):
        return True
    return reg not in boundary.architectural_offsets


@cython.ccall
def _storage_key_8616(owner: _DceRunBoundary8616, node: object) -> object:
    """Return the emitted-local identity of one variable node.

    Register storage and every variable unified with it are keyed by their
    emitted name. Other storage keeps the Alias-owned DCE key.
    """
    name: object
    unified: object
    if isinstance(node, structured_c.CVariable):
        unified = node.unified_variable
        if isinstance(node.variable, SimRegisterVariable) or unified is not None:
            name = node.name
            if isinstance(name, str) and name:
                return ("emitted", name)
    return owner._var_key(node)


def _addressed_storage_8616(owner: _DceRunBoundary8616, node: object) -> list[object]:
    """Return the emitted storage whose address one node takes.

    Third-party angr operator and operand fields are read at their dynamic
    attribute boundary.
    """
    if not (isinstance(node, structured_c.CUnaryOp) and getattr(node, "op", None) in _ADDRESS_OPERATORS_8616):
        return []
    return [
        _storage_key_8616(owner, child)
        for child in owner._iter_with_root(getattr(node, "operand", None))
        if isinstance(child, structured_c.CVariable)
    ]


def _payload_refusals_8616(
    owner: _DceRunBoundary8616,
    statements: list[tuple[object, object]],
) -> tuple[cython.bint, cython.bint, cython.bint]:
    """Return whether the tree holds a payload whose implicit reads cannot be censused.

    The flags report an opaque machine-level statement, a dirty expression with
    storage provenance, and a call without the proof that its callee reads no
    status flags.
    """
    node: object
    opaque: cython.bint = False
    flags_opaque: cython.bint = False
    unproven_call: cython.bint = False
    artifact: object = flag_artifact_for_structured_root_8616(owner.root)
    for _block, stmt in statements:
        for node in owner._iter_with_root(stmt):
            if isinstance(node, _OPAQUE_STATEMENTS_8616):
                opaque = True
            if type(node).__name__ == "CDirtyExpression" and owner._dirty_has_storage_provenance_8616(node):
                flags_opaque = True
            if isinstance(node, structured_c.CFunctionCall) and not call_has_no_implicit_status_inputs_8616(
                node, artifact
            ):
                unproven_call = True
    return opaque, flags_opaque, unproven_call


def _scan_tree_8616(
    owner: _DceRunBoundary8616,
    statements: list[tuple[object, object]],
) -> _TreeScan8616:
    """Census emitted storage, address-taken variables, and uncensurable payloads.

    One pass maps every DCE value key to the emitted storage behind it and
    collects the variables whose address is taken; a second pass notes the
    payloads whose implicit reads are not C nodes.
    """
    node: object
    key: object
    storage_by_value_key: dict[object, set[object]] = {}
    address_taken: set[object] = set()
    for _block, stmt in statements:
        for node in owner._iter_with_root(stmt):
            if isinstance(node, structured_c.CVariable):
                key = owner._node_key(node)
                if key is not None:
                    storage_by_value_key.setdefault(key, set()).add(_storage_key_8616(owner, node))
            address_taken.update(_addressed_storage_8616(owner, node))
    opaque, flags_opaque, unproven_call = _payload_refusals_8616(owner, statements)
    return _TreeScan8616(storage_by_value_key, address_taken, opaque, flags_opaque, unproven_call)


def _protected_storage_8616(owner: _DceRunBoundary8616, scan: _TreeScan8616) -> set[object]:
    """Project the protected DCE keys onto the emitted storage they stand for."""
    protected_storage: set[object] = set()
    for key in builtins.iter(owner.protected or ()):
        protected_storage.update(scan.storage_by_value_key.get(key, ()))
    return protected_storage


def _candidate_is_refused_8616(
    owner: _DceRunBoundary8616,
    stmt: structured_c.CAssignment,
    variable: SimRegisterVariable,
    boundary: _RegisterBoundary8616 | None,
    scan: _TreeScan8616,
    protected_storage: set[object],
) -> cython.bint:
    """Return whether one register-storage assignment stays for a stated reason.

    A compound assignment reads its destination: the third-party angr ``op``
    field is read at its dynamic attribute boundary.
    """
    storage_key: object
    if boundary is None or not _storage_is_unobservable_8616(variable, boundary):
        return True
    storage_key = _storage_key_8616(owner, stmt.lhs)
    if storage_key in protected_storage or storage_key in scan.address_taken or getattr(stmt, "op", None):
        return True
    if (
        boundary is not None
        and boundary.flags_offset is not None
        and operator.eq(variable.reg, boundary.flags_offset)
        and (scan.unproven_call or scan.flags_opaque)
    ):
        return True
    return not owner._expr_is_pure_local_value_8616(stmt.rhs)


def _collect_candidates_8616(
    owner: _DceRunBoundary8616,
    statements: list[tuple[object, object]],
    boundary: _RegisterBoundary8616 | None,
    scan: _TreeScan8616,
    protected_storage: set[object],
) -> _CandidateCensus8616:
    """Split the register-storage assignments into candidates and refused facts."""
    stmt: object
    variable: SimRegisterVariable | None
    storage_key: object
    raw: cython.longlong = 0
    refused: cython.longlong = 0
    candidates: list[object] = []
    defs_by_key: dict[object, list[object]] = {}
    for _block, stmt in statements:
        if not isinstance(stmt, structured_c.CAssignment):
            continue
        variable = _register_storage_8616(stmt.lhs)
        if variable is None:
            continue
        raw += 1
        if _candidate_is_refused_8616(owner, stmt, variable, boundary, scan, protected_storage):
            refused += 1
            continue
        storage_key = _storage_key_8616(owner, stmt.lhs)
        candidates.append(stmt)
        defs_by_key.setdefault(storage_key, []).append(stmt)
    return _CandidateCensus8616(candidates, defs_by_key, raw, refused)


def _seed_reads_8616(
    owner: _DceRunBoundary8616,
    stmt: object,
    scan: _TreeScan8616,
    live: set[object],
    work: deque,
) -> None:
    """Add the emitted storage one statement reads to the live set and the work list."""
    key: object
    storage_key: object
    for key in owner._collect_stmt_reads(stmt):
        for storage_key in scan.storage_by_value_key.get(key, ()):
            if storage_key not in live:
                live.add(storage_key)
                work.append(storage_key)


def _dead_candidates_8616(
    owner: _DceRunBoundary8616,
    statements: list[tuple[object, object]],
    candidates: list[object],
    defs_by_key: dict[object, list[object]],
    scan: _TreeScan8616,
) -> list[object]:
    """Return the candidates no retained statement reads, transitively.

    Liveness is seeded at the reads of every non-candidate statement (the
    ordinary DCE read census without the candidates) and closed over the
    candidates only.
    """
    stmt: object
    key: object
    candidate_ids: set[int] = {id(stmt) for stmt in candidates}
    live: set[object] = set()
    needed_ids: set[int] = set()
    work: deque = deque()
    for _block, stmt in statements:
        if id(stmt) not in candidate_ids:
            _seed_reads_8616(owner, stmt, scan, live, work)
    while work:
        key = work.popleft()
        for stmt in defs_by_key.get(key, ()):
            if id(stmt) in needed_ids:
                continue
            needed_ids.add(id(stmt))
            _seed_reads_8616(owner, stmt, scan, live, work)
    return [stmt for stmt in candidates if id(stmt) not in needed_ids]


def _remove_statements_8616(owner: _DceRunBoundary8616, blocks: list[object], dead: list[object]) -> None:
    """Drop the dead assignments from their blocks and mark their declarations prunable.

    Third-party angr statement lists are read and replaced at their dynamic
    attribute boundary.
    """
    block: object
    stmt: object
    dead_ids: set[int] = {id(stmt) for stmt in dead}
    for block in blocks:
        current: list[object] = list(getattr(block, "statements", None) or ())
        survivors: list[object] = [stmt for stmt in current if id(stmt) not in dead_ids]
        if len(survivors) != len(current):
            # Third-party angr statement list: the survivors replace the block body.
            block.statements = survivors
    for stmt in dead:
        owner.pruned_decl_keys.add(owner._var_key(stmt.lhs))


@cython.ccall
def prune_dead_register_carriers_8616(run: object) -> DceStrongLivenessStats8616:
    """Remove eligible register-storage assignments that no retained statement reads.

    Return the closed evidence counters of the scan. The tree is left untouched
    when the scan is refused or when every candidate is live. The project and
    the statement lists are third-party angr surfaces read at their dynamic
    attribute boundary.
    """
    owner: _DceRunBoundary8616 = cast(_DceRunBoundary8616, run)
    boundary: _RegisterBoundary8616 | None = _register_boundary_8616(getattr(owner.codegen, "project", None))
    blocks: list[object] = list(owner._iter_statement_blocks(owner.root))
    statements: list[tuple[object, object]] = [
        (block, stmt) for block in blocks for stmt in list(getattr(block, "statements", None) or ())
    ]
    scan: _TreeScan8616 = _scan_tree_8616(owner, statements)
    if scan.opaque:
        return DceStrongLivenessStats8616(failure_count=1)
    protected_storage: set[object] = _protected_storage_8616(owner, scan)
    census: _CandidateCensus8616 = _collect_candidates_8616(owner, statements, boundary, scan, protected_storage)
    dead: list[object] = _dead_candidates_8616(owner, statements, census.candidates, census.defs_by_key, scan)
    _remove_statements_8616(owner, blocks, dead)
    return DceStrongLivenessStats8616(
        raw_fact_count=census.raw_fact_count,
        normalized_fact_count=len(census.candidates),
        classified_fact_count=len(census.candidates),
        materialized_count=len(dead),
        live_count=len(census.candidates) - len(dead),
        refused_count=census.refused_count,
    )
