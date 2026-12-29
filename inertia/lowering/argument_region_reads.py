# cython: language_level=3, infer_types=True
"""Redirect argument-region machine loads that a unified spill variable swallowed.

Layer: Types/Lowering.
Responsibility: when the clinic's variable unification merged an argument-region
byte with a frame spill slot into one stack variable, the rendered C reads the
unified variable at the argument load's instruction. The caller pushed the
argument bytes, the interface materialized a parameter per exact offset, and
the machine load at that offset is the parameter's value — so such a read
becomes the parameter expression. A read whose instruction loads no
argument-region address, an offset without a parameter, and a read whose
variable is itself an argument byte (it already names the caller-pushed byte it
reads) stay unchanged.
Consumes alias, widening, and typed facts, including the attached IR artifact.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations

import builtins
import operator
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_variable import SimStackVariable

from .c_ast_utils import (
    _iter_c_node_children_8616,
    _iter_c_nodes_deep_8616,
    _replace_c_children_8616,
    _structured_slot_names_8616,
)
from .stack_variable_coordinates import machine_bp_offset_for_stack_variable_8616

__all__ = [
    "ArgumentRegionReadStats8616",
    "redirect_argument_region_reads_8616",
]

#: Machine-BP offsets below this hold the saved BP and the return address;
#: the caller-provided argument region starts at BP+4.
_FIRST_ARGUMENT_OFFSET_8616: cython.longlong = 4


@cython.dataclasses.dataclass()
class ArgumentRegionReadStats8616:
    """Closed evidence counters for the argument-region read redirection.

    ``raw`` counts stack-variable reads carrying a located instruction,
    ``normalized`` those whose instruction machine-loads an argument-region
    byte, ``classified`` those with a parameter at the loaded offset,
    ``materialized`` the reads replaced, and ``failure`` the classified ones
    the tree kept. ``argument_slot`` counts normalized reads whose variable is
    itself a caller-pushed argument byte; they keep their own argument.
    """

    raw_fact_count: int = 0
    normalized_fact_count: int = 0
    classified_fact_count: int = 0
    materialized_count: int = 0
    failure_count: int = 0
    argument_slot_count: int = 0

    @property
    def closed(self) -> cython.bint:
        """Return whether every classified read was materialized or failed."""
        return bool(
            0 <= self.classified_fact_count <= self.normalized_fact_count <= self.raw_fact_count
            and 0 <= self.argument_slot_count <= self.normalized_fact_count - self.classified_fact_count
            and operator.eq(
                self.classified_fact_count,
                self.materialized_count + self.failure_count,
            )
        )

    @property
    def changed(self) -> cython.bint:
        """Return whether at least one read became its parameter."""
        return bool(self.materialized_count > 0)


class _CodegenSurface8616(Protocol):
    """Dynamic codegen fields the redirect consumes."""

    cfunc: object
    _inertia_vex_ir_artifact: object


def _carried_locations_8616(root: object) -> dict:
    """Keep instruction provenance common to every occurrence of a read.

    The CALL instruction selects its destination. Argument expressions
    inherit only provenance from their own evaluation, such as a PUSH.
    """
    locations: dict = {}
    visited: set = set()
    stack: list = [(root, (None, None))]
    while stack:
        node, carried = stack.pop()
        node_id = id(node)
        instruction_addr = carried[0]
        block_addr = carried[1]
        tags = getattr(node, "tags", None)
        if isinstance(tags, dict):
            value = tags.get("ins_addr")
            if isinstance(value, int) and not isinstance(value, bool):
                instruction_addr = value
            value = tags.get("vex_block_addr")
            if isinstance(value, int) and not isinstance(value, bool):
                block_addr = value
        location = (instruction_addr, block_addr)
        if (node_id, location) in visited:
            continue
        visited.add((node_id, location))
        if locations.setdefault(node_id, location) != location:
            locations[node_id] = (None, None)
        for attr in builtins.iter(_structured_slot_names_8616(node)):
            try:
                # Dynamic third-party angr boundary: child slots vary by node class.
                value = getattr(node, attr)
            except AttributeError:
                continue
            child_location = (None, None) if isinstance(node, structured_c.CFunctionCall) and attr == "args" else location
            for child in builtins.iter(_iter_c_node_children_8616(value)):
                stack.append((child, child_location))
    return locations


def _argument_load_offsets_8616(artifact: object, instruction_addr: int) -> tuple:
    """Return the bp-relative STABLE LOAD byte offsets one instruction machine-loads."""
    row: object
    address: object
    offsets: list = []
    for block in builtins.iter(getattr(artifact, "blocks", ()) or ()):
        for row in builtins.iter(getattr(block, "instrs", ()) or ()):
            if getattr(row, "addr", None) != instruction_addr or getattr(row, "op", "") != "LOAD":
                continue
            address = row.args[0] if row.args else None
            space = getattr(address, "space", None)
            if space is None or getattr(space, "value", None) != "ss":
                continue
            base = tuple(builtins.iter(getattr(address, "base", ()) or ()))
            if base != ("bp",):
                continue
            offset = getattr(address, "offset", None)
            if isinstance(offset, int) and offset >= _FIRST_ARGUMENT_OFFSET_8616:
                offsets.append(offset)
    return tuple(offsets)


def _parameter_by_byte_8616(codegen: object, arg_list: object) -> dict:
    """Map each argument-region machine-BP byte offset to its parameter variable."""
    parameters: dict = {}
    argument: object
    variable: object
    for argument in builtins.iter(arg_list or ()):
        variable = getattr(argument, "variable", None)
        if variable is None:
            variable = getattr(argument, "unified_variable", None)
        if not isinstance(variable, SimStackVariable):
            continue
        offset = machine_bp_offset_for_stack_variable_8616(codegen, variable)
        if not isinstance(offset, int) or offset < _FIRST_ARGUMENT_OFFSET_8616:
            continue
        width = int(getattr(variable, "size", 0) or 0)
        for byte in range(offset, offset + width):
            parameters.setdefault(byte, argument)
    return parameters


def _lhs_node_ids_8616(root: object) -> set:
    """Return the identities of every assignment LHS node."""
    return {
        id(node.lhs)
        for node in builtins.iter(_iter_c_nodes_deep_8616(root))
        if isinstance(node, structured_c.CAssignment) and node.lhs is not None
    }


def _is_argument_slot_read_8616(variable: SimStackVariable, codegen: object) -> cython.bint:
    """Return whether the read's stack variable is itself a caller-pushed argument byte.

    Such a variable already names the byte the caller pushed at an exact
    machine-BP offset, so the read keeps that argument: an instruction that
    loads another argument's byte does not redefine it, whether the read is
    that instruction's own load or only inherited a consumer's address.
    """
    offset = machine_bp_offset_for_stack_variable_8616(codegen, variable)
    return isinstance(offset, int) and offset >= _FIRST_ARGUMENT_OFFSET_8616


def _redirect_target_8616(
    node: structured_c.CVariable, loaded: tuple, codegen: object, parameters: dict,
) -> object:
    """Redirect only when all loaded bytes identify one distinct parameter."""
    own_offset = machine_bp_offset_for_stack_variable_8616(codegen, node.variable)
    if not isinstance(own_offset, int):
        return None
    own_width = int(getattr(node.variable, "size", 0) or 0)
    target: object = None
    for offset in builtins.iter(loaded):
        if own_offset <= offset < own_offset + own_width:
            return None
        parameter = parameters.get(offset)
        if parameter is None or (target is not None and target is not parameter):
            return None
        target = parameter
    return target


def _collect_replacements_8616(
    root: object,
    codegen: object,
    artifact: object,
    parameters: dict,
    stats: ArgumentRegionReadStats8616,
) -> dict:
    """Classify every stack-variable read and retain the parameter replacements."""
    node: object
    replacements: dict = {}
    locations = _carried_locations_8616(root)
    lhs_ids = _lhs_node_ids_8616(root)
    for node in builtins.iter(_iter_c_nodes_deep_8616(root)):
        if (
            not isinstance(node, structured_c.CVariable)
            or id(node) in lhs_ids
            or not isinstance(node.variable, SimStackVariable)
        ):
            continue
        located = locations.get(id(node))
        if not isinstance(located, tuple) or not isinstance(located[0], int):
            continue
        stats.raw_fact_count += 1
        loaded = _argument_load_offsets_8616(artifact, located[0])
        if not loaded:
            continue
        stats.normalized_fact_count += 1
        if _is_argument_slot_read_8616(node.variable, codegen):
            stats.argument_slot_count += 1
            continue
        target = _redirect_target_8616(node, loaded, codegen, parameters)
        if target is None:
            continue
        stats.classified_fact_count += 1
        replacements[id(node)] = target
    return replacements


def redirect_argument_region_reads_8616(codegen: object) -> ArgumentRegionReadStats8616:
    """Replace reads a unified spill variable swallowed with their parameter expressions.

    The machine loads an argument-region byte at the read's instruction; the
    interface materialized a parameter per exact offset; so the read is the
    parameter's value, and the unified variable that also covers a frame spill
    byte must not be read there. A read whose variable is itself an argument
    byte keeps that argument. Every other read stays unchanged.
    """
    stats = ArgumentRegionReadStats8616()
    # Dynamic third-party angr codegen boundary: the function, its tree and the
    # attached IR artifact are optional attributes.
    boundary = cast(_CodegenSurface8616, codegen)
    cfunc = getattr(boundary, "cfunc", None)
    root = getattr(cfunc, "statements", None)
    artifact = getattr(boundary, "_inertia_vex_ir_artifact", None)
    if cfunc is None or root is None or artifact is None:
        return stats
    arg_list = getattr(cfunc, "arg_list", None)
    if not arg_list:
        return stats
    parameters = _parameter_by_byte_8616(codegen, arg_list)
    if not parameters:
        return stats
    replacements = _collect_replacements_8616(root, codegen, artifact, parameters, stats)
    if not replacements:
        return stats
    applied: set = set()

    def transform(child: object) -> object:
        """Replace one classified read by its parameter variable."""
        parameter = replacements.get(id(child))
        if parameter is None:
            return child
        applied.add(id(child))
        return parameter

    _replace_c_children_8616(root, transform)
    stats.materialized_count = len(applied)
    stats.failure_count = len(replacements) - len(applied)
    boundary._inertia_argument_region_read_stats_8616 = stats
    return stats
