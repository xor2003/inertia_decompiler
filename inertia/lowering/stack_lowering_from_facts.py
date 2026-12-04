# cython: language_level=3, infer_types=True
"""Materialize stack variables from alias-proven stack facts.

Layer: Types/Lowering.
Responsibility: consumes alias, widening, and typed facts to bind stable SS/BP
stack accesses to real variables before final C emission.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations

import builtins
import contextlib
import logging
import operator
import os
import typing
from collections.abc import Collection, Iterable, Mapping
from typing import Any, Protocol, cast, overload

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimType, SimTypeChar, SimTypeLong, SimTypePointer, SimTypeShort
from angr.sim_variable import SimStackVariable
from archinfo import Arch

from inertia.alias.alias_model_impl import AliasStorageFacts
from inertia.ir.analysis.stack_frame_ir import FrameAccessArtifact, StackFrameSlot
from inertia.lowering.annotations import ANNOTATION_KEY, StackAnnotationPurpose8616, annotate_function
from inertia.pipeline.errors import PipelineHardError

from .stack_lowering_result import (
    StackLoweringResult,
    StackLoweringStatus,
    StackSlotFailure,
)
from .stack_variable_binding import (
    StackVariableBinding,
    build_stack_variable_bindings_8616,
)
from .stack_variable_coordinates import (
    record_stack_variable_coordinate_alias_8616,
    record_stack_variable_coordinate_projection_8616,
    stack_variable_coordinate_registry_8616,
)
from .stack_variable_display_names import (
    apply_stack_variable_projection_name_8616,
    generated_stack_variable_name_8616,
)

__all__ = [
    "attach_cod_stack_alias_annotations_8616",
    "build_stack_variable_bindings_from_alias_facts_8616",
    "canonical_stack_offset_8616",
    "lower_stack_accesses_from_alias_facts_8616",
]

log: logging.Logger = logging.getLogger(__name__)


class _StackSlotIdentityLike(Protocol):
    base: object
    offset: cython.longlong
    width: int | None


@cython.ccall
def _dynamic_boundary_attr_8616(obj: object, name: object, default: object = None) -> object:
    """Dynamic angr/codegen boundary: read optional project, C AST, or metadata attributes."""
    return getattr(obj, name, default)


@cython.ccall
def _stack_slot_identity_from_fact_8616(fact: AliasStorageFacts) -> _StackSlotIdentityLike | None:
    """Return the owned stack-slot identity carried by an alias fact."""
    identity = fact.identity
    if not isinstance(identity, tuple) or len(identity) < 2 or identity[0] != "stack":
        return None
    return cast(_StackSlotIdentityLike, identity[1])


def _typed_bp_frame_slots_8616(
    codegen: object,
    required_ranges: object = None,
) -> tuple[StackFrameSlot, ...]:
    """Return typed SS:BP slots in the materializer's explicit evidence scope."""
    artifact = _dynamic_boundary_attr_8616(codegen, "_inertia_vex_ir_frame")
    if not isinstance(artifact, FrameAccessArtifact):
        return ()
    return tuple(
        slot
        for slot in iter(artifact.slots)
        if slot.base == "bp" and slot.role in {"local", "arg"} and slot.size > 0
        and (required_ranges is None or (slot.offset, slot.size) in required_ranges)
    )


@cython.ccall
def _binding_covers_frame_slot_8616(binding: StackVariableBinding, slot: StackFrameSlot) -> cython.bint:
    """Return whether one alias-proven binding covers the typed frame-slot byte range."""
    binding_offset = _canonical_stack_offset_8616(binding.bp_offset)
    slot_offset = _canonical_stack_offset_8616(slot.offset)
    if not isinstance(binding_offset, int) or not isinstance(slot_offset, int):
        return False
    binding_size = max(binding.size, 1)
    slot_size = max(slot.size, 1)
    return binding_offset <= slot_offset and binding_offset + binding_size >= slot_offset + slot_size


def _unbound_typed_frame_slots_8616(
    bindings: Iterable[StackVariableBinding],
    slots: Iterable[StackFrameSlot],
) -> tuple[StackFrameSlot, ...]:
    """Return typed BP frame slots not covered by any alias-proven binding."""
    binding_tuple = tuple(bindings)
    return tuple(slot for slot in iter(slots) if not any(_binding_covers_frame_slot_8616(binding, slot) for binding in iter(binding_tuple)))


def _normalized_cod_stack_names_8616(stack_aliases: object) -> dict[cython.longlong, dict[str, object]]:
    """Normalize optional label coordinates without manufacturing layout facts."""
    valid_aliases = (
        (bp_disp, alias)
        for bp_disp, alias in builtins.iter(stack_aliases.items())
        if isinstance(bp_disp, int) and isinstance(alias, str) and alias
    )
    return {
        (bp_disp - 2 if bp_disp > 0 else bp_disp): {
            "name": alias,
            "purpose": StackAnnotationPurpose8616.NAME_ONLY,
        }
        for bp_disp, alias in builtins.iter(sorted(valid_aliases))
    }


def attach_cod_stack_alias_annotations_8616(project: object, func_addr: cython.longlong, cod_metadata: object) -> cython.bint:
    """Attach COD BP stack aliases as lowering-owned stack-name evidence.

    COD aliases are optional naming evidence, not a source-body oracle.  This
    bridge records normalized names before decompiler recovery. Their typed
    purpose excludes them from stack/prototype layout recovery: a label is
    never evidence for an argument's existence, position, or width.
    """
    func: object
    functions: object
    stack_aliases = _dynamic_boundary_attr_8616(cod_metadata, "stack_aliases")
    if not isinstance(stack_aliases, dict) or not stack_aliases:
        return False
    kb = _dynamic_boundary_attr_8616(project, "kb")
    functions = _dynamic_boundary_attr_8616(kb, "functions")
    if functions is None:
        return False
    try:
        function_for_addr = _dynamic_boundary_attr_8616(functions, "function")
        if not callable(function_for_addr):
            return False
        func = function_for_addr(addr=func_addr, create=True)
    except (AttributeError, KeyError):
        return False
    if func is None:
        return False
    info = _dynamic_boundary_attr_8616(func, "info")
    if not isinstance(info, dict):
        info = {}
        typing.cast(typing.Any, func).info = info
    annotations = info.setdefault(
        ANNOTATION_KEY,
        {
            "stack_vars": {},
            "global_vars": {},
            "source_lines": (),
            "source_return_lines": (),
        },
    )
    if not isinstance(annotations, dict):
        return False
    stack_vars = annotations.setdefault("stack_vars", {})
    if not isinstance(stack_vars, dict):
        return False
    normalized_specs = _normalized_cod_stack_names_8616(stack_aliases)
    if not normalized_specs:
        return False
    changed = any(
        not isinstance(stack_vars.get(offset), dict)
        or any(operator.ne(stack_vars[offset].get(key), value) for key, value in builtins.iter(spec.items()))
        for offset, spec in builtins.iter(normalized_specs.items())
    )
    annotate_function(
        project,
        func_addr,
        stack_vars=cast(dict[int, str | dict[str, object]], normalized_specs),
    )
    return changed


@cython.ccall
def canonical_stack_offset_8616(offset: object) -> object:
    """Normalize integer 16-bit stack offsets while preserving unknown values."""
    if not isinstance(offset, int):
        return offset
    if 0x8000 <= offset <= 0xFFFF:
        return offset - 0x10000
    return offset


@overload
def _canonical_stack_offset_8616(offset: cython.longlong) -> cython.longlong: ...


@overload
def _canonical_stack_offset_8616(offset: object) -> object: ...


def _canonical_stack_offset_8616(offset: object) -> object:
    """Compatibility wrapper for internal typed stack-lowering callers."""
    return canonical_stack_offset_8616(offset)


def build_stack_variable_bindings_from_alias_facts_8616(
    alias_facts: object,
) -> object:
    """Build stack variable bindings from typed alias storage facts."""

    def _impl() -> object:
        """Build StackVariableBinding list from alias storage facts.

        Only stack-space facts with proven BP base are accepted.
        Naming: offset < 0 → local_N, offset > 0 → arg_N, offset == 0 → frame_base.

        Returns empty list if no stack facts exist.
        """
        current_size: object
        slot: object
        fact: object
        address_sizes: dict[cython.longlong, cython.longlong] = {}
        preferred_names: dict[cython.longlong, str] = {}

        for fact in alias_facts:
            if not isinstance(fact, AliasStorageFacts):
                continue
            slot = _stack_slot_identity_from_fact_8616(fact)
            if slot is None or slot.base != "bp":
                continue

            offset = _canonical_stack_offset_8616(slot.offset)
            width = slot.width

            if not isinstance(offset, int):
                continue

            size = width if isinstance(width, int) and width > 0 else 1
            # Compiled value-typed dicts coerce the .get() default into the
            # value type (raising "an integer is required" for a missing
            # key); the membership form keeps the interpreted None-default
            # semantics exactly.
            current_size = address_sizes[offset] if offset in address_sizes else None
            if current_size is None or size > current_size:
                address_sizes[offset] = size

            if offset < 0:
                name = f"local_{abs(offset):x}"
            elif offset > 0:
                name = f"arg_{abs(offset):x}"
            else:
                name = "frame_base"
            preferred_names[offset] = name

        if not address_sizes:
            return []

        return cast(
            list[Any],
            build_stack_variable_bindings_8616(
                sorted(tuple(address_sizes.items())),
                preferred_names=preferred_names,
            ),
        )

    return _impl()


@cython.ccall
def _stack_object_name(offset: cython.longlong, codegen: object | None = None) -> str:
    cfunc: object
    arg: object
    offset = _canonical_stack_offset_8616(offset)
    if not isinstance(offset, int):
        return "arg_0"

    arg_offsets: set[cython.longlong] = set()
    cfunc = _dynamic_boundary_attr_8616(codegen, "cfunc") if codegen is not None else None
    if cfunc is not None:
        arg_list = _dynamic_boundary_attr_8616(cfunc, "arg_list", ())
        if not isinstance(arg_list, Iterable):
            arg_list = ()
        for arg in arg_list:
            arg_var = _dynamic_boundary_attr_8616(arg, "variable")
            if isinstance(arg_var, SimStackVariable):
                arg_offset = _canonical_stack_offset_8616(_dynamic_boundary_attr_8616(arg_var, "offset"))
                if isinstance(arg_offset, int):
                    arg_offsets.add(arg_offset)

    if offset in arg_offsets:
        return f"arg_{offset:x}"

    if offset >= 0:
        return f"local_{offset:x}"
    return f"local_{-offset:x}"


@cython.ccall
def _stack_type_for_size(size: cython.longlong, *, codegen: object | None = None) -> SimType:
    """Return one exact-width unsigned scalar type or refuse unsupported widths."""
    scalar_types: dict[cython.longlong, SimType] = {
        1: SimTypeChar(signed=False),
        2: SimTypeShort(signed=False),
        4: SimTypeLong(signed=False),
    }
    try:
        t = scalar_types[size]
    except KeyError as exc:
        raise ValueError(f"unsupported scalar stack width {size}") from exc
    if codegen is not None:
        project = _dynamic_boundary_attr_8616(codegen, "project")
        cfunc = _dynamic_boundary_attr_8616(codegen, "cfunc")
        arch = _dynamic_boundary_attr_8616(project, "arch") or _dynamic_boundary_attr_8616(cfunc, "arch")
        if isinstance(arch, Arch):
            t = t.with_arch(arch)
    return t


@cython.ccall
def _promote_direct_stack_cvariable(
    codegen: object,
    cvar: object,
    size: cython.longlong,
    target_type: SimType,
    *,
    preserve_existing_type: cython.bint = False,
) -> None:
    """Update the type and size on an existing stack CVariable."""
    variable: object
    if cvar is not None:
        current_type = _dynamic_boundary_attr_8616(cvar, "variable_type")
        if not preserve_existing_type and not isinstance(current_type, SimTypePointer):  # noqa: SIM102
            if isinstance(cvar, structured_c.CVariable):
                cvar.variable_type = target_type
                _record_promoted_variable_type_8616(codegen, cvar, target_type)
        variables = (
            cvar.variable,
            cvar.unified_variable,
        )
        for variable in variables:
            if isinstance(variable, SimStackVariable) and (
                not isinstance(variable.size, int) or variable.size < size
            ):
                variable.size = size


@cython.ccall
def _record_promoted_variable_type_8616(codegen: object, cvar: object, target_type: SimType) -> None:
    """Keep angr's variable manager coherent with a promoted stack storage type.

    ``CFunction.refresh()`` rebuilds ``unified_local_vars`` from the manager's
    types, and angr types a native stack anchor by its one-byte SSA value. A
    storage promoted over that anchor stays ``char`` in the manager unless the
    promotion is recorded, and the next text regeneration shrinks it back.
    """
    variable = _dynamic_boundary_attr_8616(cvar, "unified_variable") or _dynamic_boundary_attr_8616(
        cvar, "variable"
    )
    variable_manager = _dynamic_boundary_attr_8616(_dynamic_boundary_attr_8616(codegen, "cfunc"), "variable_manager")
    if not isinstance(variable, SimStackVariable) or variable_manager is None:
        return
    variable_manager.set_variable_type(variable, target_type)


def _apply_stack_binding_name_8616(cvar: object, preferred_name: object) -> object:
    unified: object
    if not isinstance(preferred_name, str) or not preferred_name:
        return None
    variable = _dynamic_boundary_attr_8616(cvar, "variable")
    current_names = (
        _dynamic_boundary_attr_8616(variable, "name"),
        _dynamic_boundary_attr_8616(cvar, "name"),
        _dynamic_boundary_attr_8616(_dynamic_boundary_attr_8616(cvar, "unified_variable"), "name"),
    )
    if any(isinstance(name, str) and name and not generated_stack_variable_name_8616(name) for name in iter(current_names)):
        return None
    changed_name = None
    if isinstance(variable, SimStackVariable) and operator.ne(_dynamic_boundary_attr_8616(variable, "name"), preferred_name):
        variable.name = preferred_name
        changed_name = preferred_name
    if operator.ne(_dynamic_boundary_attr_8616(cvar, "name"), preferred_name):
        with contextlib.suppress(Exception):
            typing.cast(typing.Any, cvar).name = preferred_name
            changed_name = preferred_name
    unified = _dynamic_boundary_attr_8616(cvar, "unified_variable")
    if unified is not None and operator.ne(_dynamic_boundary_attr_8616(unified, "name"), preferred_name):
        typing.cast(typing.Any, unified).name = preferred_name
        changed_name = preferred_name
    return changed_name


@cython.ccall
def _arg_cvar_at_stack_offset_8616(codegen: object, offset: cython.longlong) -> object | None:
    """Return an existing argument at one canonical entry-SP offset."""
    cfunc: object
    projection: object
    arg: object
    cfunc = _dynamic_boundary_attr_8616(codegen, "cfunc")
    if cfunc is None:
        return None
    arg_list = _dynamic_boundary_attr_8616(cfunc, "arg_list", ())
    if not isinstance(arg_list, Iterable):
        arg_list = ()
    registry = stack_variable_coordinate_registry_8616(codegen)
    for arg in tuple(arg_list):
        if not isinstance(arg, structured_c.CVariable) or not isinstance(arg.variable, SimStackVariable):
            continue
        projection = registry.for_variable(arg.variable)
        # Native argument objects can retain BP-relative offsets after their
        # exact entry-SP projection is published. Never reinterpret that view.
        entry_offset = projection.entry_sp_offset if projection is not None else arg.variable.offset
        if operator.eq(_canonical_stack_offset_8616(entry_offset), offset):
            return cast(object, arg)
    return None


@cython.ccall
def _register_stack_cvar_surface_8616(codegen: object, cvar: object, target_type: object) -> None:
    """Register a stack CVariable in codegen metadata without replacing stronger args."""
    variable = _dynamic_boundary_attr_8616(cvar, "variable")
    if not isinstance(variable, SimStackVariable):
        return
    cfunc = _dynamic_boundary_attr_8616(codegen, "cfunc")
    variables_in_use = _dynamic_boundary_attr_8616(cfunc, "variables_in_use")
    if isinstance(variables_in_use, dict):
        variables_in_use[variable] = cvar
    unified_locals = _dynamic_boundary_attr_8616(cfunc, "unified_local_vars")
    if isinstance(unified_locals, dict):
        unified_locals[variable] = {(cvar, _dynamic_boundary_attr_8616(cvar, "variable_type") or target_type)}


@cython.ccall
def _record_stack_cvar_8616(
    codegen: object,
    cvar: object,
    *,
    binding_name: object,
    offset: cython.longlong,
    bp_offset: cython.longlong,
    size: cython.longlong,
    publish_machine_bp: cython.bint,
) -> object:
    """Record projection name and machine-BP coordinates for one CVariable."""
    if isinstance(binding_name, str) and binding_name:
        apply_stack_variable_projection_name_8616(
            codegen,
            cvar=cvar,
            entry_sp_offset=offset,
            size=size,
            name=binding_name,
        )
    variable = _dynamic_boundary_attr_8616(cvar, "variable")
    if isinstance(variable, SimStackVariable) and publish_machine_bp:
        record_stack_variable_coordinate_projection_8616(
            codegen,
            variable=variable,
            cvar=cvar,
            bp_offset=bp_offset,
            entry_sp_offset=offset,
            size=size,
            display_name=binding_name if isinstance(binding_name, str) else None,
        )
    return cvar


def _materialize_existing_views_8616(
    codegen: object,
    variables_in_use: object,
    *,
    offset: cython.longlong,
    bp_offset: cython.longlong,
    size: cython.longlong,
    target_type: object,
    binding_name: object,
    publish_machine_bp: cython.bint,
) -> object | None:
    """Promote and record matching regenerated views at this storage start."""
    _candidate_cvar: object
    _variable: object
    candidate_cvar: object
    variable: object
    if not isinstance(variables_in_use, dict):
        return None
    matches = [
        (var, cvar)
        for var, cvar in builtins.iter(variables_in_use.items())
        if isinstance(var, SimStackVariable)
        and operator.eq(_canonical_stack_offset_8616(var.offset), offset)
        and (not isinstance(var.size, int) or var.size <= size)
    ]
    if not matches:
        return None
    canonical_var, canonical_cvar = min(
        matches,
        key=lambda item: (
            operator.ne(item[0].size, size),
            not isinstance(item[0].size, int) or item[0].size < size,
            str(item[0].name or ""),
        ),
    )
    for _variable, candidate_cvar in matches:
        _promote_direct_stack_cvariable(codegen, candidate_cvar, size, target_type)
        _apply_stack_binding_name_8616(candidate_cvar, binding_name)
        _register_stack_cvar_surface_8616(codegen, candidate_cvar, target_type)
    if not isinstance(canonical_var, SimStackVariable):
        return None
    recorded = _record_stack_cvar_8616(
        codegen, canonical_cvar,
        binding_name=binding_name, offset=offset, bp_offset=bp_offset,
        size=size, publish_machine_bp=publish_machine_bp,
    )
    for variable, _candidate_cvar in matches:
        if variable is canonical_var or not publish_machine_bp:
            continue
        record_stack_variable_coordinate_alias_8616(
            codegen,
            bp_offset=bp_offset,
            size=size,
            variable=variable,
        )
    return recorded


@cython.ccall
def _materialize_new_stack_cvar_8616(
    codegen: object,
    cfunc: object,
    variables_in_use: object,
    *,
    offset: cython.longlong,
    size: cython.longlong,
    target_type: object,
    binding_name: object,
) -> tuple[object, object]:
    """Create and register a fresh SimStackVariable + CVariable pair."""
    variable = SimStackVariable(
        offset,
        size,
        base="bp",
        name=binding_name or _stack_object_name(offset),
        region=_dynamic_boundary_attr_8616(cfunc, "addr"),
    )
    cvar = structured_c.CVariable(variable, variable_type=target_type, codegen=codegen)
    _apply_stack_binding_name_8616(cvar, binding_name)

    if isinstance(variables_in_use, dict):
        variables_in_use[variable] = cvar

    unified_locals = _dynamic_boundary_attr_8616(cfunc, "unified_local_vars")
    if isinstance(unified_locals, dict):
        unified_locals[variable] = {(cvar, target_type)}

    stack_local_candidates = _dynamic_boundary_attr_8616(codegen, "_inertia_stack_local_declaration_candidates")
    if isinstance(stack_local_candidates, dict):
        stack_local_candidates[id(variable)] = (variable, cvar)

    sort_local_vars = _dynamic_boundary_attr_8616(cfunc, "sort_local_vars")
    if callable(sort_local_vars):
        with contextlib.suppress(Exception):
            sort_local_vars()
    return variable, cvar


@cython.ccall
def _materialize_stack_cvar_8616(
    codegen: object,
    offset: object,
    size: cython.longlong,
    *,
    machine_bp_offset: object,
    preferred_name: object,
    publish_machine_bp: cython.bint,
) -> object | None:
    """Materialize one stack CVariable at an entry-SP offset."""
    cfunc: object
    existing: object
    cfunc = _dynamic_boundary_attr_8616(codegen, "cfunc")
    if cfunc is None:
        return None
    offset = _canonical_stack_offset_8616(offset)
    if not isinstance(offset, int):
        return None
    bp_offset = _canonical_stack_offset_8616(machine_bp_offset)
    if machine_bp_offset is None:
        bp_offset = offset
    if not isinstance(bp_offset, int):
        return None
    binding_name = preferred_name
    if bp_offset < 0 and generated_stack_variable_name_8616(binding_name):
        binding_name = _stack_object_name(bp_offset, codegen=codegen)

    target_type = _stack_type_for_size(size, codegen=codegen)
    if offset >= 2:
        arg_cvar = _arg_cvar_at_stack_offset_8616(codegen, offset)
        if isinstance(arg_cvar, structured_c.CVariable):
            _promote_direct_stack_cvariable(
                codegen,
                arg_cvar,
                size,
                target_type,
                preserve_existing_type=True,
            )
            _apply_stack_binding_name_8616(arg_cvar, binding_name)
            _register_stack_cvar_surface_8616(codegen, arg_cvar, target_type)
            return _record_stack_cvar_8616(
                codegen, arg_cvar,
                binding_name=binding_name, offset=offset, bp_offset=bp_offset,
                size=size, publish_machine_bp=publish_machine_bp,
            )

    # Reconcile every regenerated view at this exact storage start. angr may
    # rebuild byte variables after an earlier Alias-proven word projection.
    variables_in_use = _dynamic_boundary_attr_8616(cfunc, "variables_in_use")
    existing = _materialize_existing_views_8616(
        codegen, variables_in_use,
        offset=offset, bp_offset=bp_offset, size=size, target_type=target_type,
        binding_name=binding_name, publish_machine_bp=publish_machine_bp,
    )
    if existing is not None:
        return existing

    _variable, cvar = _materialize_new_stack_cvar_8616(
        codegen, cfunc, variables_in_use,
        offset=offset, size=size, target_type=target_type, binding_name=binding_name,
    )
    return _record_stack_cvar_8616(
        codegen, cvar,
        binding_name=binding_name, offset=offset, bp_offset=bp_offset,
        size=size, publish_machine_bp=publish_machine_bp,
    )


@cython.ccall
def materialize_stack_cvar_at_offset_from_facts_8616(
    codegen: object,
    offset: cython.longlong,
    size: cython.longlong = 2,
    *,
    machine_bp_offset: int | None = None,
    preferred_name: object = None,
    publish_machine_bp: cython.bint = True,
) -> object | None:
    """Register a stack CVariable from an exact entry-SP projection.

    ``offset`` is angr's entry-SP coordinate. ``machine_bp_offset`` records the
    originating SS:BP displacement when Alias and frame evidence supplied one;
    legacy callers default to an identity projection. A native entry-SP access
    without BP-frame proof must disable publication of that machine relation.
    """

    return _materialize_stack_cvar_8616(
        codegen,
        offset,
        size,
        machine_bp_offset=machine_bp_offset,
        preferred_name=preferred_name,
        publish_machine_bp=publish_machine_bp,
    )


@cython.ccall
def _stable_stack_fact_count_8616(alias_facts: object) -> cython.longlong:
    """Count alias facts carrying a stable stack identity."""
    return len(
        [
            fact
            for fact in iter(alias_facts)
            if isinstance(fact, AliasStorageFacts)
            and isinstance(fact.identity, tuple)
            and len(fact.identity) >= 2
            and fact.identity[0] == "stack"
        ]
    )


@cython.ccall
def _stable_bp_fact_count_8616(alias_facts: object) -> cython.longlong:
    """Count alias facts carrying a stable BP stack-slot identity."""
    return len(
        [
            fact
            for fact in iter(alias_facts)
            if isinstance(fact, AliasStorageFacts)
            and (slot := _stack_slot_identity_from_fact_8616(fact)) is not None
            and slot.base == "bp"
        ]
    )


@cython.ccall
def _stack_lowering_debug_stats_8616(
    stable_stack_fact_count: cython.longlong,
    stable_bp_fact_count: cython.longlong,
    bindings: Collection[StackVariableBinding],
    typed_frame_slots: Collection[StackFrameSlot],
    unbound_typed_frame_slots: Collection[StackFrameSlot],
) -> dict[str, cython.longlong]:
    """Build the stack-lowering debug counter block."""
    return {
        "stable_stack_fact_count": stable_stack_fact_count,
        "stable_bp_fact_count": stable_bp_fact_count,
        "stack_binding_count": len(bindings),
        "stack_slot_candidates": len(bindings),
        "stack_slot_bindings": len(bindings),
        "stack_slot_materialized": 0,
        "stack_slot_failed": 0,
        "typed_frame_raw_fact_count": len(typed_frame_slots),
        "typed_frame_normalized_fact_count": len(typed_frame_slots),
        "typed_frame_classified_fact_count": len(typed_frame_slots),
        "typed_frame_bound_count": len(typed_frame_slots) - len(unbound_typed_frame_slots),
        "typed_frame_failure_count": len(unbound_typed_frame_slots),
    }


@cython.ccall
def _materialization_offset_for_binding_8616(
    codegen: object,
    binding: object,
    offset: cython.longlong,
    size: cython.longlong,
    entry_sp_offsets_by_bp_range: object,
) -> cython.longlong:
    """Resolve the entry-SP materialization offset for one binding."""
    existing_projection: object
    materialization_offset: object
    if not isinstance(offset, int):
        raise TypeError(f"invalid stack binding offset {binding.bp_offset!r}")
    if entry_sp_offsets_by_bp_range is None:
        existing_projection = stack_variable_coordinate_registry_8616(
            codegen
        ).for_bp_range(offset, size)
        materialization_offset = (
            existing_projection.entry_sp_offset
            if existing_projection is not None
            else offset
        )
    else:
        materialization_offset = entry_sp_offsets_by_bp_range.get(
            (offset, size)
        )
    if not isinstance(materialization_offset, int):
        raise TypeError(
            f"missing entry-SP projection for BP range {(offset, size)!r}"
        )
    return materialization_offset


@cython.ccall
def _materialize_stack_bindings_8616(
    codegen: object,
    bindings: Iterable[StackVariableBinding],
    entry_sp_offsets_by_bp_range: Mapping[tuple[int, int], int] | None,
) -> tuple[cython.longlong, list[StackSlotFailure], list[tuple[cython.longlong, str]]]:
    """Materialize each alias-proven binding; failures are typed, not fatal."""
    binding: object
    materialized_count = 0
    failures_list: list[StackSlotFailure] = []
    materialized: list[tuple[cython.longlong, str]] = []

    for binding in bindings:
        offset = _canonical_stack_offset_8616(binding.bp_offset)
        size = binding.size if binding.size > 0 else 2
        try:
            materialization_offset = _materialization_offset_for_binding_8616(
                codegen, binding, offset, size, entry_sp_offsets_by_bp_range,
            )
            cvar = materialize_stack_cvar_at_offset_from_facts_8616(
                codegen,
                materialization_offset,
                size,
                machine_bp_offset=offset,
                preferred_name=binding.var_name,
            )
            materialized_name = _dynamic_boundary_attr_8616(
                _dynamic_boundary_attr_8616(cvar, "variable"), "name"
            ) or _dynamic_boundary_attr_8616(
                cvar, "name"
            )
            materialized_count += 1
            materialized.append(
                (int(offset), str(materialized_name or _stack_object_name(int(offset), codegen=codegen)))
            )
        except Exception as exc:
            fallback_offset = _canonical_stack_offset_8616(binding.bp_offset)
            if not isinstance(fallback_offset, int):
                fallback_offset = 0
            failures_list.append(
                StackSlotFailure(
                    offset=fallback_offset,
                    size=size,
                    reason=str(exc),
                )
            )
            log.debug(
                "stage=stack_lowering_from_facts function=%#x offset=%r failed: %s",
                _dynamic_boundary_attr_8616(_dynamic_boundary_attr_8616(codegen, "cfunc"), "addr", -1) or -1,
                fallback_offset,
                exc,
            )
    return materialized_count, failures_list, materialized


def lower_stack_accesses_from_alias_facts_8616(
    codegen: object,
    alias_facts: object,
    *,
    required_bp_ranges: object = None,
    entry_sp_offsets_by_bp_range: Mapping[tuple[int, int], int] | None = None,
) -> StackLoweringResult:
    """Lower alias-proven BP facts into proven angr entry-SP CVariable surfaces."""

    def _impl() -> StackLoweringResult:
        """Primary stack lowering: consume alias facts, not linear expression patterns.

        Rules:
        - Only consume alias facts
        - No regex on generated C
        - No linear expression guessing
        - If facts exist but variables cannot be materialized, report failure

        Materialization means registering real SimStackVariable + CVariable objects
        in codegen.cfunc.variables_in_use. Creating StackVariableBinding metadata is
        NOT materialization.
        """
        lane: object
        binding: object
        bindings = build_stack_variable_bindings_from_alias_facts_8616(alias_facts)
        typed_frame_slots = _typed_bp_frame_slots_8616(codegen, required_bp_ranges)
        unbound_typed_frame_slots = _unbound_typed_frame_slots_8616(bindings, typed_frame_slots)
        stable_stack_fact_count = _stable_stack_fact_count_8616(alias_facts)
        stable_bp_fact_count = _stable_bp_fact_count_8616(alias_facts)
        debug_stats = _stack_lowering_debug_stats_8616(
            stable_stack_fact_count,
            stable_bp_fact_count,
            bindings,
            typed_frame_slots,
            unbound_typed_frame_slots,
        )
        typing.cast(typing.Any, codegen)._inertia_stack_lowering_debug = debug_stats
        typing.cast(typing.Any, codegen)._inertia_stack_variable_bindings = tuple(bindings)
        if unbound_typed_frame_slots:
            raise PipelineHardError(
                "typed BP frame slots not covered by alias-proven stack bindings",
                layer="stack_lowering",
                details={"unbound_slots": [slot.to_dict() for slot in iter(unbound_typed_frame_slots)]},
            )
        if os.environ.get("INERTIA_DEBUG_STACK_FACTS"):
            log.warning(
                "[stack-lowering] bindings=%d stable_stack=%d stable_bp=%d",
                len(bindings),
                stable_stack_fact_count,
                stable_bp_fact_count,
            )
            for binding in bindings[:16]:
                log.warning("[stack-lowering] binding=%r", binding)

        if not bindings:
            return StackLoweringResult(
                status=StackLoweringStatus.OK,
                failures=[],
                materialized=[],
                diagnostics=[
                    "stack_lowering_source=alias_facts bindings=0 materialized=0",
                    f"stable_stack_fact_count={stable_stack_fact_count}",
                    f"stable_bp_fact_count={stable_bp_fact_count}",
                ],
            )

        typing.cast(typing.Any, codegen)._inertia_stack_bindings = bindings
        typing.cast(typing.Any, codegen)._inertia_stack_lowering_source = "alias_facts"
        typing.cast(typing.Any, codegen)._inertia_semantic_stack_binding_count = len(bindings)

        materialized_count, failures_list, materialized = _materialize_stack_bindings_8616(
            codegen, bindings, entry_sp_offsets_by_bp_range,
        )

        typing.cast(typing.Any, codegen)._inertia_semantic_stack_materialized_count = materialized_count
        debug_stats["stack_slot_materialized"] = materialized_count
        debug_stats["stack_slot_failed"] = len(failures_list)

        # ── Update STACK lane contract counters ──
        # AGENTS rule: bindings are NOT materialization.
        # bound = number of StackVariableBindings created
        # materialized = number of SimStackVariables registered in variables_in_use
        lane = _dynamic_boundary_attr_8616(codegen, "_inertia_stack_lane")
        if lane is not None:
            typing.cast(typing.Any, lane).bound = len(bindings)
            typing.cast(typing.Any, lane).materialized = materialized_count

        # ── HARD CONTRACT: bindings > 0 && materialized == 0 → PipelineHardError ──
        if len(bindings) > 0 and materialized_count == 0:
            raise PipelineHardError(
                "stable stack slots not materialized",
                layer="stack_lowering",
            )

        ok = len(failures_list) == 0

        return StackLoweringResult(
            status=StackLoweringStatus.OK if ok else StackLoweringStatus.PARTIAL,
            failures=failures_list,
            materialized=materialized,
            diagnostics=[
                f"stack_lowering_source=alias_facts bindings={len(bindings)} materialized={materialized_count}",
                f"stable_stack_fact_count={stable_stack_fact_count}",
                f"stable_bp_fact_count={stable_bp_fact_count}",
            ],
        )

    return _impl()
