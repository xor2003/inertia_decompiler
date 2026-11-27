# cython: language_level=3, infer_types=True
"""Runtime-SP observation ownership shared by the call-input gate and validation.

Layer: Types/Lowering.
Responsibility: declare, once, which runtime stack-pointer observations
outside explicit owner nodes are proved owned, so the materializing gate and
the independent validation can never disagree. Consumes the structured C tree
through the register owner's runtime view.
Do not recover semantics from COD, source, assembly, or rendered C text
"""
from __future__ import annotations

import builtins
import dataclasses
import operator

import cython
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_variable import SimMemoryVariable

from .c_ast_utils import _iter_c_nodes_deep_8616
from .call_stack_input_contracts import call_stack_has_runtime_sp_8616

ESP_RUNTIME_STATE_SLOT_8616: cython.longlong = 0x1_0018


@dataclasses.dataclass(frozen=True, )
class RuntimeSPOwnershipScope8616:
    """Which runtime-SP observations outside explicit owner nodes are proved owned.

    ``esp_lane_addr``/``esp_lane_region`` name the canonical esp runtime-state
    lane while an entry-SP capture publication exists (-1 without one);
    ``gp_owned_nodes`` are the nodes the GP-lowering owner materialized.
    """

    esp_lane_addr: cython.longlong
    esp_lane_region: cython.longlong
    gp_owned_nodes: object


@cython.ccall
def runtime_sp_ownership_scope_8616(
    codegen: object, function_addr: cython.longlong, capture: object,
) -> RuntimeSPOwnershipScope8616:
    """Return the runtime-SP ownership scope of one function under its live capture.

    A present entry-SP capture backs the canonical esp lane of this function,
    and the GP-lowering owner pins the nodes it materialized on the codegen.
    This is the one derivation both the materializing gate and the independent
    validation consume, so neither can be stricter than the other.
    """
    # Dynamic codegen boundary: the GP-lowering owner publishes its record.
    gp_owned_nodes = getattr(codegen, "_inertia_gp_materialized_lane_nodes_8616", ())
    if not isinstance(gp_owned_nodes, (tuple, frozenset)):
        gp_owned_nodes = ()
    present = capture is not None
    return RuntimeSPOwnershipScope8616(
        ESP_RUNTIME_STATE_SLOT_8616 if present else -1,
        function_addr if present else -1,
        gp_owned_nodes,
    )


@cython.ccall
def capture_backed_esp_lane_8616(
    node: object, esp_lane_addr: cython.longlong, esp_lane_region: cython.longlong,
) -> cython.bint:
    """Return whether one CVariable is the canonical esp runtime-state lane."""
    variable = getattr(node, "variable", None)
    return bool(
        isinstance(variable, SimMemoryVariable)
        and operator.eq(variable.addr, esp_lane_addr)
        and operator.eq(variable.size, 4)
        and variable.category == "inertia_gp_register_state"
        and isinstance(variable.region, int)
        and operator.eq(variable.region, esp_lane_region)
    )


def _explicitly_owned_ids_8616(allowed: object) -> set:
    """Return the identities of every node under an explicitly allowed owner."""
    allowed_ids: set[cython.longlong] = set()
    node: object
    item: object
    for item in builtins.iter(allowed):
        for node in builtins.iter(_iter_c_nodes_deep_8616(item)):
            allowed_ids.add(id(node))
    return allowed_ids


def _lowering_owned_ids_8616(gp_owned_nodes: object) -> set:
    """Return the identities of the nodes the GP-lowering owner materialized."""
    gp_owned_ids: set[cython.longlong] = set()
    inner: object
    pinned: object
    for pinned in builtins.iter(gp_owned_nodes):
        gp_owned_ids.add(id(pinned))
        for inner in builtins.iter(_iter_c_nodes_deep_8616(pinned)):
            gp_owned_ids.add(id(inner))
    return gp_owned_ids


@cython.ccall
def unowned_runtime_sp_observations_8616(
    root: object, allowed: object, scope: RuntimeSPOwnershipScope8616,
    limit: cython.longlong = 8,
) -> tuple:
    """Return up to ``limit`` runtime-SP observations of ``root`` with no proved owner.

    Nodes under an explicitly allowed owner (a capture assignment, a verified
    call context) are owned. So is the canonical esp-lane CVariable while the
    capture backs it: the GP-lowering materializes it from the live-in version
    as a projection of the captured entry value. So is any observation inside a
    node the GP-lowering owner materialized: its typed record proves exactly
    that observation and refuses unsafe current-state reads. Anything else
    still requires its own owner.
    """
    allowed_ids = _explicitly_owned_ids_8616(allowed)
    gp_owned_ids = _lowering_owned_ids_8616(scope.gp_owned_nodes)
    unowned: list[object] = []
    node: object
    for node in builtins.iter(_iter_c_nodes_deep_8616(root)):
        if id(node) in allowed_ids or not isinstance(node, c.CVariable):
            continue
        if not call_stack_has_runtime_sp_8616(node):
            continue
        if (
            scope.esp_lane_addr >= 0
            and capture_backed_esp_lane_8616(node, scope.esp_lane_addr, scope.esp_lane_region)
        ):
            continue
        if id(node) in gp_owned_ids:
            continue
        unowned.append(node)
        if operator.eq(len(unowned), limit):
            break
    return tuple(unowned)
