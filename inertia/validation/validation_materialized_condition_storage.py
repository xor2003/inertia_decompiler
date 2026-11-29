# cython: language_level=3, infer_types=True
"""Validate storage identity for conditions materialized by Structuring.

Layer: Tail Validation.
Responsibility: capture the typed stack-storage surface of CFG-owned conditions
before and after Rewrite so a late pass cannot silently redirect a condition.

This module compares condition origin keys and ``SimStackVariable`` coordinates.
A field of a stack variable is the byte range it occupies, not the whole
object its variable was declared as.
Names and rendered C are intentionally excluded: they are presentation details,
not evidence of storage identity. It does not recover or repair conditions.

Package ownership contract (canonical inertia/validation package):
Layer: Validation.
Owns canonical equivalence checking and validation diagnostics.
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof.
"""

from __future__ import annotations
import typing
import cython

from dataclasses import dataclass
from enum import Enum
from typing import Protocol, cast

from angr.analyses.decompiler.structured_codegen.c import (
    CDoWhileLoop,
    CForLoop,
    CIfBreak,
    CIfElse,
    CVariable,
    CVariableField,
    CWhileLoop,
)
from angr.sim_type import SimType
from angr.sim_variable import SimStackVariable

from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.structuring.condition_materialization import condition_key_from_tags_8616
import dataclasses


class _CodegenBoundary8616(Protocol):
    """Describe the third-party angr codegen field used by this validator."""

    cfunc: object


class _CFunctionBoundary8616(Protocol):
    """Describe variant root fields exposed by angr structured C functions."""

    body: object
    statements: object
    stmt: object


class _ValidationFailureBoundary8616(Protocol):
    """Describe validation-failure metadata attached to angr codegen."""

    _inertia_postprocess_validation_failed: cython.bint
    _inertia_postprocess_validation_failure_pass: object
    _inertia_postprocess_validation_failure_error: object


@dataclasses.dataclass(frozen=True, order=True)
class ConditionStackStorageView8616:
    """Identify one stack variable without relying on its display name."""

    base: object
    offset: cython.longlong
    size: cython.longlong


@dataclasses.dataclass(frozen=True, order=True)
class MaterializedConditionStorageEntry8616:
    """Bind one Structuring condition origin to its stack-storage views."""

    key: object
    stack_views: object


@dataclasses.dataclass(frozen=True)
class MaterializedConditionStorageSurface8616:
    """Hold the deterministic storage surface for all owned conditions."""

    entries: object

    @property
    def has_materialized_conditions(self) -> cython.bint:
        """Return whether at least one keyed Structuring condition was found."""
        return bool(self.entries)


class MaterializedConditionStorageIntegrityStatus8616(Enum):
    """Classify whether Rewrite preserved an observed condition surface."""

    UNOBSERVED = "unobserved"
    STABLE = "stable"
    DRIFTED = "drifted"


@dataclasses.dataclass(frozen=True)
class MaterializedConditionStorageIntegrityResult8616:
    """Describe a before/after condition-storage integrity comparison."""

    status: MaterializedConditionStorageIntegrityStatus8616
    before: MaterializedConditionStorageSurface8616
    after: MaterializedConditionStorageSurface8616

    @property
    def drifted(self) -> cython.bint:
        """Return whether Rewrite changed a previously observed surface."""
        return self.status is MaterializedConditionStorageIntegrityStatus8616.DRIFTED


@cython.ccall
def _codegen_root_8616(codegen: object) -> object | None:
    """Return the structured C root through the dynamic angr boundary."""
    root: object
    field_name: object
    try:
        cfunc = cast(_CodegenBoundary8616, codegen).cfunc
    except AttributeError:
        return None
    boundary = cast(_CFunctionBoundary8616, cfunc)
    for field_name in ("body", "statements", "stmt"):
        # Dynamic third-party boundary: angr variants expose different root fields.
        root = getattr(boundary, field_name, None)
        if root is not None:
            return cast(object, root)
    return cfunc


def _condition_expressions_8616(node: object) -> object:
    """Return condition expressions owned directly by one structured node."""
    if isinstance(node, CIfElse):
        # Dynamic third-party boundary: angr stores if/elif pairs in this field.
        pairs = tuple(getattr(node, "condition_and_nodes", ()) or ())
        return tuple(condition for condition, _body in iter(pairs))
    if isinstance(node, (CIfBreak, CForLoop, CWhileLoop, CDoWhileLoop)):
        return tuple((node.condition,)) if node.condition is not None else tuple(())
    return ()


@cython.ccall
def _is_cfg_materialized_condition_8616(condition: object) -> cython.bint:
    """Return whether Structuring marked this condition as CFG-materialized."""
    tags: object
    node: object
    for node in _iter_c_nodes_deep_8616(condition):
        # Dynamic third-party boundary: structured C tags are optional mappings.
        tags = getattr(node, "tags", None)
        if isinstance(tags, dict) and tags.get("inertia_structuring_condition_cfg_materialized_8616") is True:
            return True
    return False


@cython.ccall
def _field_width_bytes_8616(field: object, codegen: object) -> object:
    """Return a field type's byte width on the target, binding an unbound type to the codegen's target."""
    type_: object
    bits: object
    type_ = field.type
    if not isinstance(type_, SimType):
        return None
    try:
        bits = type_.size
    except ValueError:
        try:
            bits = type_.with_arch(codegen.project.arch).size
        except (AttributeError, TypeError, ValueError):
            return None
    if not isinstance(bits, int) or isinstance(bits, bool) or bits <= 0:
        return None
    return max(1, (bits + 7) // 8)


@cython.ccall
def _field_storage_view_8616(node: object) -> object:
    """Return the stack view of one field of a stack variable, else ``None``.

    A field evaluates exactly the byte range that starts ``field_offset`` bytes
    above its variable, so a condition on it reads that range and not the
    whole object its variable was declared as. A field reached through a
    pointer reads the pointer's target, which is not stack storage: it keeps
    the pointer variable's own view. An inexact offset or an unknown width
    also keep the variable's view.
    """
    if not isinstance(node, CVariableField) or node.var_is_ptr:
        return None
    base = node.variable
    if not isinstance(base, CVariable):
        return None
    variable = base.variable
    if not isinstance(variable, SimStackVariable):
        return None
    field_offset = node.field.offset
    if not isinstance(field_offset, int) or isinstance(field_offset, bool) or field_offset < 0:
        return None
    width = _field_width_bytes_8616(node.field, base.codegen)
    if width is None:
        return None
    return ConditionStackStorageView8616(base=variable.base, offset=variable.offset + field_offset, size=width)


@cython.ccall
def _stack_views_8616(condition: object) -> tuple[ConditionStackStorageView8616, ...]:
    """Collect deterministic stack coordinates used by one C condition.

    A variable that a field view already places is not reported again as the
    whole object: the field is the storage the condition reads.
    """
    node: object
    view: object
    views: set[ConditionStackStorageView8616] = set()
    field_bases: set[cython.longlong] = set()
    nodes = tuple(_iter_c_nodes_deep_8616(condition))
    for node in nodes:
        view = _field_storage_view_8616(node)
        if view is not None:
            views.add(view)
            field_bases.add(id(node.variable))
    for node in nodes:
        if not isinstance(node, CVariable) or not isinstance(node.variable, SimStackVariable):
            continue
        if id(node) in field_bases:
            continue
        variable = node.variable
        if not isinstance(variable.base, str) or not isinstance(variable.offset, int) or not isinstance(variable.size, int):
            continue
        views.add(
            ConditionStackStorageView8616(
                base=variable.base,
                offset=variable.offset,
                size=variable.size,
            )
        )
    return tuple(sorted(views))


@cython.ccall
def capture_materialized_condition_storage_surface_8616(
    codegen: object,
) -> MaterializedConditionStorageSurface8616:
    """Capture keyed stack storage for every CFG-materialized condition."""
    key: object
    root: object
    condition: object
    node: object
    root = _codegen_root_8616(codegen)
    if root is None:
        return MaterializedConditionStorageSurface8616(entries=())
    entries: list[MaterializedConditionStorageEntry8616] = []
    for node in _iter_c_nodes_deep_8616(root):
        for condition in _condition_expressions_8616(node):
            if not _is_cfg_materialized_condition_8616(condition):
                continue
            key = condition_key_from_tags_8616(condition)
            if key is None:
                continue
            entries.append(
                MaterializedConditionStorageEntry8616(
                    key=key,
                    stack_views=_stack_views_8616(condition),
                )
            )
    return MaterializedConditionStorageSurface8616(entries=tuple(sorted(entries)))


@cython.ccall
def compare_materialized_condition_storage_surfaces_8616(
    before: MaterializedConditionStorageSurface8616,
    after: MaterializedConditionStorageSurface8616,
) -> MaterializedConditionStorageIntegrityResult8616:
    """Classify storage drift without treating names as semantic evidence."""
    if not before.has_materialized_conditions:
        status = MaterializedConditionStorageIntegrityStatus8616.UNOBSERVED
    elif before == after:
        status = MaterializedConditionStorageIntegrityStatus8616.STABLE
    else:
        status = MaterializedConditionStorageIntegrityStatus8616.DRIFTED
    return MaterializedConditionStorageIntegrityResult8616(
        status=status,
        before=before,
        after=after,
    )


@cython.ccall
def record_materialized_condition_storage_failure_8616(
    codegen: object,
    result: MaterializedConditionStorageIntegrityResult8616,
) -> cython.bint:
    """Record a hard postprocess failure when a protected surface drifted."""
    if not result.drifted:
        return False
    boundary = cast(_ValidationFailureBoundary8616, codegen)
    boundary._inertia_postprocess_validation_failed = True
    boundary._inertia_postprocess_validation_failure_pass = "materialized_condition_storage_integrity"
    boundary._inertia_postprocess_validation_failure_error = (
        "Rewrite changed CFG-materialized condition stack storage: "
        f"before={result.before!r} after={result.after!r}"
    )
    return True
