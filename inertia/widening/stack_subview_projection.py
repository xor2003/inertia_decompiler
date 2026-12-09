# cython: language_level=3, infer_types=True
"""Materialize Widening-proven structured-C stack object views.

Layer: Widening.
Responsibility: project accepted stack-object byte views into structured C
only after the current Widening artifact proves one unique containing owner.
Consumes Alias-proven storage identity through the typed Widening artifact.
Do not join values from rendered text, cosmetic shape, postprocess, or
CLI/reporting evidence.

This pass consumes structured C AST shape as a materialization target, not as
semantic evidence. It refuses missing, stale, incomplete, ambiguous,
cross-region, wrong-offset, wrong-scale, or unsafe write projections. Do not
move this work to postprocess or infer it from rendered C or assembly text.

An owner operand that a materialized plan built is read as the whole object: the
read decision never resolves it again as a wider carrier of a narrower logical
read, for the real pass and for the applicability probe alike.
"""

from __future__ import annotations

import dataclasses
from enum import Enum
from typing import Any, cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c

from inertia.lowering.c_ast_utils import _replace_c_children_8616
from inertia.pipeline.errors import PipelineHardError
from inertia.widening.stack_memory_objects_contracts import (
    StackMemoryObjectWideningArtifact8616,
)
from inertia.widening.stack_subview_expression import (
    StackSubviewRhsEffect8616,
    StackSubviewRhsEffectKind8616,
    classify_subview_rhs_8616,
    clone_stack_subview_owner_operand_8616,
    is_stack_subview_owner_operand_8616,
    make_scalar_subview_read_expr_8616,
    make_scalar_subview_write_assignment_8616,
    scalar_subview_proof_8616,
)
from inertia.widening.stack_subview_proof import (
    StackObjectViewProof8616,
    StackObjectViewResolution8616,
    StackObjectViewResolutionKind8616,
    current_stack_object_widening_8616,
    resolve_stack_object_view_8616,
    resolve_widened_stack_object_read_8616,
    stack_variable_range_8616,
)
from inertia.widening.word_projection_recomposition import _unsigned_integer_width_8616


@cython.dataclasses.dataclass()
class StackSubviewProjectionStats8616:
    """Closed evidence counters for contained stack-subview materialization."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0


@dataclasses.dataclass(frozen=True, )
class _StackSubviewCandidate8616:
    """One syntax-normalized stack subview recomposition candidate."""

    container: structured_c.CVariable
    subview: structured_c.CVariable
    projection_bits: int | None


@cython.ccall
def _dynamic_attr_8616(obj: object, name: object, default: object = None) -> Any:  # noqa: ANN401
    """Read optional third-party codegen state at the dynamic AST boundary."""
    return getattr(obj, name, default)


@cython.ccall
def _unwrap_casts_8616(node: object) -> object:
    """Remove syntax-only C casts while matching a structured expression."""
    while isinstance(node, structured_c.CTypeCast):
        node = node.expr
    return node


@cython.ccall
def _constant_int_8616(node: object) -> int | None:
    """Return an integer C constant value without parsing rendered text."""
    node = _unwrap_casts_8616(node)
    if isinstance(node, structured_c.CConstant) and isinstance(node.value, int):
        return node.value
    return None


@cython.ccall
def _projection_candidate_8616(node: object) -> object:
    """Match a byte projection multiplied or shifted into a wider value."""
    scale: object
    shift: object
    scale_node: object
    subview_node: object
    node = _unwrap_casts_8616(node)
    if not isinstance(node, structured_c.CBinaryOp):
        return None
    if node.op == "Shl":
        subview = _unwrap_casts_8616(node.lhs)
        shift = _constant_int_8616(node.rhs)
        if isinstance(subview, structured_c.CVariable) and shift is not None:
            return subview, shift
        return None
    if node.op != "Mul":
        return None
    for subview_node, scale_node in ((node.lhs, node.rhs), (node.rhs, node.lhs)):
        subview = _unwrap_casts_8616(subview_node)
        scale = _constant_int_8616(scale_node)
        if not isinstance(subview, structured_c.CVariable) or scale is None:
            continue
        projection_bits = scale.bit_length() - 1 if scale > 0 and scale & (scale - 1) == 0 else None
        return subview, projection_bits
    return None


@cython.ccall
def _stack_subview_candidate_8616(node: object) -> _StackSubviewCandidate8616 | None:
    """Match an OR recomposition with one direct container and one projected view."""
    projection: object
    container_node: object
    projection_node: object
    node = _unwrap_casts_8616(node)
    if not isinstance(node, structured_c.CBinaryOp) or node.op != "Or":
        return None
    for container_node, projection_node in ((node.lhs, node.rhs), (node.rhs, node.lhs)):
        container = _unwrap_casts_8616(container_node)
        projection = _projection_candidate_8616(projection_node)
        if isinstance(container, structured_c.CVariable) and projection is not None:
            subview, projection_bits = projection
            return _StackSubviewCandidate8616(container, subview, projection_bits)
    return None


@cython.ccall
def _word_byte_proof_8616(proof: object) -> StackObjectViewProof8616 | None:
    """Accept the currently supported exact byte view of a word owner."""
    if proof is None or proof.owner_size != 2 or proof.view_size != 1:
        return None
    return proof if proof.relative_offset in {0, 1} else None


@cython.ccall
def _increment_codegen_counter_8616(codegen: object, name: object, amount: cython.longlong) -> None:
    """Accumulate evidence on the dynamic third-party codegen boundary."""
    current = _dynamic_attr_8616(codegen, name, 0)
    current_value = current if isinstance(current, int) else 0
    setattr(cast(Any, codegen), name, current_value + amount)


class _StackSubviewPlanKind8616(Enum):
    """Which owned constructor materializes one proven subview plan."""

    WRITE_ASSIGNMENT = "write_assignment"
    PROJECTION = "projection"
    READ = "read"


@dataclasses.dataclass(frozen=True, )
class _StackSubviewPlan8616:
    """One proven materialization deferred until the pass commits a write."""

    kind: _StackSubviewPlanKind8616
    proof: StackObjectViewProof8616


@dataclasses.dataclass(frozen=True, )
class SubviewApplicabilityProbe8616:
    """Read-only evidence that subview materialization is a proven no-op.

    ``stats`` is ``None`` when the pass would exit before publishing
    diagnostics (missing ``cfunc.statements``), and otherwise carries the same
    counters an executed no-op run would publish.
    """

    stats: StackSubviewProjectionStats8616 | None


@cython.ccall
def _subview_child_policy_8616(parent: object, attr: object) -> cython.bint:
    """Keep assignment lvalues and address operands outside value projection."""
    if isinstance(parent, structured_c.CAssignment) and attr == "lhs":
        return False
    return not (
        isinstance(parent, structured_c.CUnaryOp)
        and parent.op in {"Reference", "AddressOf"}
        and attr == "operand"
    )


@cython.ccall
def _finish_stack_subview_stats_8616(
    codegen: object, stats: StackSubviewProjectionStats8616
) -> None:
    """Publish subview diagnostics and enforce the closed evidence loop."""
    counter: object
    value: object
    for counter, value in (
        ("_inertia_stack_subview_raw_fact_count", stats.raw_fact_count),
        ("_inertia_stack_subview_normalized_fact_count", stats.normalized_fact_count),
        ("_inertia_stack_subview_classified_fact_count", stats.classified_fact_count),
        ("_inertia_stack_subview_materialized_count", stats.materialized_count),
        ("_inertia_stack_subview_failure_count", stats.failure_count),
    ):
        _increment_codegen_counter_8616(codegen, counter, value)
    cast(Any, codegen)._inertia_stack_subview_last_stats_8616 = stats
    if stats.classified_fact_count > 0 and stats.materialized_count == 0:
        raise PipelineHardError(
            "classified contained stack subview was not materialized",
            layer="widening",
        )


def materialize_contained_stack_subviews_8616(codegen: object) -> cython.bint:
    """Project proven word-owned byte views from the current Widening decision."""
    root: object
    cfunc = _dynamic_attr_8616(codegen, "cfunc", None)
    root = _dynamic_attr_8616(cfunc, "statements", None)
    if root is None:
        return False
    artifact = current_stack_object_widening_8616(codegen)

    stats = StackSubviewProjectionStats8616()

    def transform(node: object) -> object:
        """Materialize one proven recomposition, direct read, or direct write."""
        plan: object
        plan = _subview_materialization_plan_8616(codegen, cfunc, artifact, stats, node)
        if plan is None:
            return node
        return _materialize_subview_plan_8616(codegen, node, plan)

    changed = _replace_c_children_8616(
        root, transform, should_process_child=_subview_child_policy_8616
    )
    _finish_stack_subview_stats_8616(codegen, stats)
    return bool(changed and stats.materialized_count > 0)


def stack_subview_projection_probe_8616(codegen: object) -> SubviewApplicabilityProbe8616 | None:
    """Prove whether subview materialization can change the current C AST.

    Runs the exact materialization decision of
    :func:`materialize_contained_stack_subviews_8616` over the same child
    traversal and child policy, but never invokes a ``make_*`` constructor and
    never writes to the AST. Every decided materialization increments
    ``stats.materialized_count`` before a node is built, so a probe that
    finishes with ``materialized_count == 0`` proves the real pass cannot
    change the AST.

    Returns ``None`` when the pass may change the AST or when the decision
    surface is unknown; the caller must keep the pass applicable. On a proven
    no-op it returns the probe evidence: ``stats`` is ``None`` when the real
    pass would return before publishing diagnostics, otherwise the accumulated
    counters an executed no-op run would have published. Boundary exceptions
    raised by the real decision path (``PipelineHardError``, traversal
    contract errors) propagate identically; unexpected boundary type failures
    are treated as unknown.
    """
    root: object
    cfunc = _dynamic_attr_8616(codegen, "cfunc", None)
    root = _dynamic_attr_8616(cfunc, "statements", None)
    if root is None:
        return SubviewApplicabilityProbe8616(stats=None)
    artifact = current_stack_object_widening_8616(codegen)
    stats = StackSubviewProjectionStats8616()

    def probe_transform(node: object) -> object:
        """Evaluate one node's plan without constructing or writing it."""
        if stats.materialized_count:
            return node
        _subview_materialization_plan_8616(codegen, cfunc, artifact, stats, node)
        return node

    try:
        _replace_c_children_8616(
            root, probe_transform, should_process_child=_subview_child_policy_8616
        )
    except (AttributeError, TypeError):
        return None
    if stats.classified_fact_count > 0 or stats.materialized_count > 0:
        return None
    return SubviewApplicabilityProbe8616(stats=stats)


@cython.ccall
def _subview_materialization_plan_8616(
    codegen: object,
    cfunc: object,
    artifact: StackMemoryObjectWideningArtifact8616 | None,
    stats: StackSubviewProjectionStats8616,
    node: object,
) -> _StackSubviewPlan8616 | None:
    """Decide one node's materialization; shared by transform and probe."""
    plan: object
    plan = _write_assignment_subview_plan_8616(codegen, cfunc, artifact, stats, node)
    if plan is not None:
        return plan
    plan = _projection_candidate_subview_plan_8616(codegen, cfunc, artifact, stats, node)
    if plan is not None:
        return plan
    return _read_subview_plan_8616(codegen, cfunc, artifact, stats, node)


@cython.ccall
def _materialize_subview_plan_8616(
    codegen: object, node: object, plan: _StackSubviewPlan8616
) -> object:
    """Build the replacement node for one proven materialization plan."""
    if plan.kind is _StackSubviewPlanKind8616.WRITE_ASSIGNMENT:
        return cast(
            object,
            make_scalar_subview_write_assignment_8616(
                codegen, cast(structured_c.CAssignment, node), plan.proof
            ),
        )
    if plan.kind is _StackSubviewPlanKind8616.PROJECTION:
        return clone_stack_subview_owner_operand_8616(plan.proof.owner)
    return make_scalar_subview_read_expr_8616(codegen, plan.proof)


@cython.ccall
def _write_assignment_subview_plan_8616(
    codegen: object,
    cfunc: object,
    artifact: StackMemoryObjectWideningArtifact8616 | None,
    stats: StackSubviewProjectionStats8616,
    node: object,
) -> _StackSubviewPlan8616 | None:
    """Plan a proven scalar-subview write assignment, or None."""
    proof: object
    if not (
        isinstance(node, structured_c.CAssignment) and isinstance(node.lhs, structured_c.CVariable)
    ):
        return None
    resolution = resolve_stack_object_view_8616(
        codegen,
        cfunc,
        artifact,
        node.lhs,
    )
    if resolution.kind is StackObjectViewResolutionKind8616.NOT_CANDIDATE:
        return None
    stats.raw_fact_count += 1
    proof = scalar_subview_proof_8616(resolution.proof)
    rhs_effect = classify_subview_rhs_8616(node.rhs)
    if not _write_rhs_supported_8616(resolution, proof, node.rhs, rhs_effect):
        stats.failure_count += 1
        return None
    assert proof is not None
    stats.normalized_fact_count += 1
    stats.classified_fact_count += 1
    stats.materialized_count += 1
    return _StackSubviewPlan8616(_StackSubviewPlanKind8616.WRITE_ASSIGNMENT, proof)


@cython.ccall
def _write_rhs_supported_8616(
    resolution: StackObjectViewResolution8616,
    proof: object,
    rhs: object,
    rhs_effect: StackSubviewRhsEffect8616,
) -> cython.bint:
    """Check the resolution, proof, and RHS effect all support the write."""
    return (
        resolution.kind is StackObjectViewResolutionKind8616.ACCEPTED
        and proof is not None
        and isinstance(rhs, structured_c.CExpression)
        and _rhs_effect_supported_8616(rhs_effect, proof)
    )


@cython.ccall
def _rhs_effect_supported_8616(
    rhs_effect: StackSubviewRhsEffect8616, proof: StackObjectViewProof8616
) -> cython.bint:
    """Check the RHS effect kind is proven safe for owner writes."""
    if rhs_effect.kind is StackSubviewRhsEffectKind8616.UNSUPPORTED:
        return False
    return (
        rhs_effect.kind is not StackSubviewRhsEffectKind8616.OWNER_PRESERVING_CALLS
        or proof.source.calls_preserve_owner(rhs_effect.callsite_addrs)
    )


@cython.ccall
def _projection_candidate_subview_plan_8616(
    codegen: object,
    cfunc: object,
    artifact: StackMemoryObjectWideningArtifact8616 | None,
    stats: StackSubviewProjectionStats8616,
    node: object,
) -> _StackSubviewPlan8616 | None:
    """Plan a proven contained byte projection, or None."""
    candidate: object
    proof: object
    candidate = _stack_subview_candidate_8616(node)
    if candidate is None:
        return None
    stats.raw_fact_count += 1
    resolution = resolve_stack_object_view_8616(
        codegen,
        cfunc,
        artifact,
        candidate.subview,
    )
    proof = _word_byte_proof_8616(resolution.proof)
    if proof is None or not _candidate_projection_proven_8616(candidate, resolution, proof, codegen, artifact):
        stats.failure_count += 1
        return None
    stats.normalized_fact_count += 1
    stats.classified_fact_count += 1
    stats.materialized_count += 1
    return _StackSubviewPlan8616(_StackSubviewPlanKind8616.PROJECTION, proof)


@cython.ccall
def _candidate_projection_proven_8616(
    candidate: _StackSubviewCandidate8616,
    resolution: StackObjectViewResolution8616,
    proof: StackObjectViewProof8616,
    codegen: object,
    artifact: StackMemoryObjectWideningArtifact8616 | None,
) -> cython.bint:
    """Require both the proven storage range and a value representing its full word."""
    return (
        candidate.projection_bits == 8
        and resolution.kind is StackObjectViewResolutionKind8616.ACCEPTED
        and proof.relative_offset == 1
        and _unsigned_integer_width_8616(proof.owner.variable_type, 16)
        and _owner_range_matches_8616(proof, candidate, artifact, codegen)
    )


@cython.ccall
def _owner_range_matches_8616(
    proof: StackObjectViewProof8616,
    candidate: _StackSubviewCandidate8616,
    artifact: object,
    codegen: object,
) -> cython.bint:
    """Check the proven owner range covers the projected container byte."""
    container_range = (
        stack_variable_range_8616(candidate.container.variable, artifact.function_addr, codegen=codegen)
        if artifact is not None
        else None
    )
    owner_range = (proof.source.address.offset, proof.source.address.size)
    return container_range in {(owner_range[0], 1), owner_range}


@cython.ccall
def _read_subview_plan_8616(
    codegen: object,
    cfunc: object,
    artifact: StackMemoryObjectWideningArtifact8616 | None,
    stats: StackSubviewProjectionStats8616,
    node: object,
) -> _StackSubviewPlan8616 | None:
    """Plan a proven scalar-subview read of a stack variable, or None."""
    proof: object
    if not isinstance(node, structured_c.CVariable):
        return None
    resolution = resolve_stack_object_view_8616(codegen, cfunc, artifact, node)
    if (
        resolution.kind is StackObjectViewResolutionKind8616.NOT_CANDIDATE
        and not is_stack_subview_owner_operand_8616(node)
    ):
        # An owner operand is read as the whole object: never a wider carrier of a narrower read.
        resolution = resolve_widened_stack_object_read_8616(
            codegen,
            cfunc,
            artifact,
            node,
        )
    if resolution.kind is StackObjectViewResolutionKind8616.NOT_CANDIDATE:
        return None
    stats.raw_fact_count += 1
    proof = scalar_subview_proof_8616(resolution.proof)
    if resolution.kind is not StackObjectViewResolutionKind8616.ACCEPTED or proof is None:
        stats.failure_count += 1
        return None
    stats.normalized_fact_count += 1
    stats.classified_fact_count += 1
    stats.materialized_count += 1
    return _StackSubviewPlan8616(_StackSubviewPlanKind8616.READ, proof)


__all__ = [
    "StackSubviewProjectionStats8616",
    "SubviewApplicabilityProbe8616",
    "materialize_contained_stack_subviews_8616",
    "stack_subview_projection_probe_8616",
]
