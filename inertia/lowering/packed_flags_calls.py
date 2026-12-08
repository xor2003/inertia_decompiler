# cython: language_level=3, infer_types=True
"""Consume exact binary callee status summaries at structured calls.

Layer: Types/Lowering.
Consumes alias, widening, and typed facts.
Do not recover semantics from COD, source, assembly, or rendered C text.

Responsibility: consume binary callee flag summaries at structured call nodes.
An exact target with no status inputs can preserve a dead-carrier proof. Unknown
targets or summaries refuse it. This does not make calls pure or removable.
"""

from __future__ import annotations

import operator

import cython
from angr.analyses.decompiler.structured_codegen.c import CFunctionCall, CStatement

from inertia.ir.status_flag_lift_context import (
    StatusFlagLiftArtifact8616,
    resolve_status_flag_lift_artifact_8616,
)
from inertia.lowering.runtime_memory_helpers import proven_generated_runtime_accessor_8616
from inertia.semantics.status_flag_contracts import StatusFlag8616
from inertia.widening.segmented_load_identity import segmented_load_identity_8616


@cython.ccall
def flag_artifact_for_structured_root_8616(root: object) -> StatusFlagLiftArtifact8616 | None:
    """Resolve function-owned evidence at the third-party codegen boundary."""
    resolved: object
    if not isinstance(root, CStatement) or root.codegen is None:
        return None
    try:
        codegen = root.codegen
        resolved = resolve_status_flag_lift_artifact_8616(codegen.project, codegen.cfunc.addr)
    except AttributeError:
        return None
    return resolved.artifact if resolved is not None else None


def call_has_no_implicit_status_inputs_8616(
    call: CFunctionCall, artifact: object,
) -> cython.bint:
    """Require a typed memory projection, a generated runtime accessor, or an exact binary callee summary.

    A generated runtime accessor is a macro of the runtime header proven by its
    owned tag: it has no machine callee and reads no status flags.
    """
    attached_target: object
    if segmented_load_identity_8616(call) is not None:
        return True
    if proven_generated_runtime_accessor_8616(call) is not None:
        return True
    if artifact is None or call.callee_func is None:
        return False
    target = call.callee_func.addr
    attached_target = call.tags.get("inertia_target_addr_8616", target)
    if not isinstance(target, int) or operator.ne(attached_target, target):
        return False
    effects = tuple(effect for address, effect in iter(artifact.callee_effects) if address == target)
    return len(effects) == 1 and operator.eq(effects[0].reads, StatusFlag8616.NONE)
