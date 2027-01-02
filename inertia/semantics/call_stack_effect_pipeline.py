# cython: language_level=3, infer_types=True
"""Connect exact call-stack Semantics to the pre-Alias function SSA path.

Layer: Semantics.
Responsibility: orchestrate IR import, authoritative callsite summaries,
Semantics-owned call effects, and function SSA before Alias consumes stack
versions. This module only coordinates owned typed artifacts at their earliest
valid boundary.
Owns instruction effects, flags, branch meaning, and expression interpretation.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import builtins
import dataclasses
import enum
import hashlib
import operator
import os
import time
from collections.abc import MutableMapping
from dataclasses import replace
from typing import Any, Protocol, cast

import cython

from inertia.alias.segment_stack_restore import refresh_x86_16_stack_restore_proofs_8616
from inertia.ir.core import IRFunctionArtifact
from inertia.ir.declared_entry_pipeline import (
    DeclaredEntryInput8616,
    DeclaredEntryPipeline8616,
    GuardedBootEntry8616,
    UnprovedDeclaredEntry8616,
    _retained_input_8616,
)
from inertia.ir.function_ir_registry import (
    FunctionIRArtifactFailure8616,
    FunctionIRArtifactVerdict8616,
    publish_function_ir_artifact_8616,
)
from inertia.ir.function_ssa_registry import (
    FunctionSSAArtifactFailure8616,
    FunctionSSAArtifactResolution8616,
    FunctionSSAArtifactStage8616,
    FunctionSSAArtifactVerdict8616,
    function_boundary_at_address_8616,
    publish_function_ssa_artifact_8616,
    registered_function_ssa_artifact_8616,
)
from inertia.ir.near_call_entry_pipeline import NativeNearCallPipeline8616
from inertia.ir.ssa_function import SSAFunctionArtifact, build_x86_16_function_ssa
from inertia.ir.vex_import import build_x86_16_ir_function_artifact, codegen_function_8616
from inertia.pipeline.errors import PipelineHardError
from inertia.semantics.callsite_summary_program import (
    build_callsite_summary_inventory_with_program_evidence_8616,
)

from .call_outputs import CallOutputArtifact8616, materialize_call_outputs_8616
from .call_register_roles import build_call_register_roles_8616
from .call_return_segment import collect_return_segment_frames_8616
from .call_stack_allocation import collect_call_stack_allocation_candidates_8616
from .call_stack_effects import (
    CallStackEffectArtifact8616,
    materialize_call_stack_effects_8616,
)
from .call_target_evidence_8616 import (
    publish_call_semantic_projection_8616,
)
from .scoped_call_projection import ScopedCallSemanticInput8616, scoped_call_semantic_input_8616


class _CFunctionBoundary8616(Protocol):
    """Minimal generated-function identity used by this pass."""

    addr: cython.longlong


class _FunctionBoundary8616(Protocol):
    """Owned metadata extension on a third-party recovered function."""

    info: MutableMapping[str, object]


class _CodegenBoundary8616(Protocol):
    """Dynamic angr codegen plus owned semantic artifact extensions."""

    cfunc: _CFunctionBoundary8616 | None
    _inertia_vex_ir_artifact: IRFunctionArtifact
    _inertia_vex_ir_summary: object
    _inertia_vex_ir_frame: object
    _inertia_vex_ir_source_function_8616: object
    _inertia_vex_ir_function_ssa: SSAFunctionArtifact
    _inertia_vex_ir_function_ssa_stage_8616: FunctionSSAArtifactStage8616
    _inertia_raw_vex_ir_artifact_8616: IRFunctionArtifact
    _inertia_raw_vex_ir_frame_8616: object
    _inertia_raw_vex_ir_function_ssa_8616: SSAFunctionArtifact
    _inertia_call_stack_effect_artifact_8616: CallStackEffectArtifact8616
    _inertia_call_output_artifact_8616: CallOutputArtifact8616
    _inertia_call_semantic_projection_8616: CallSemanticProjection8616


@dataclasses.dataclass(frozen=True, )
class CallSemanticProjection8616:
    """Coherent immutable IR-to-Semantics projection for one function snapshot."""

    source_ir: IRFunctionArtifact
    effects: CallStackEffectArtifact8616
    outputs: CallOutputArtifact8616
    function_ssa: SSAFunctionArtifact
    scoped_input: ScopedCallSemanticInput8616 | None = None
    #: Content digest of the source IR this projection was built from;
    #: recorded at build time so a later invocation can prove its consuming
    #: raw IR is content-identical even when the embedded artifacts are not
    #: picklable (None = not recorded; callers fall back to identity).
    source_digest: str | None = None

    @property
    def complete(self) -> cython.bint:
        """Return whether every projection has closed evidence accounting."""
        function_addr = self.source_ir.function_addr
        accounting = bool(
            self.effects.stats.closed
            and self.outputs.stats.closed
            and operator.eq(self.effects.function.function_addr, function_addr)
            and operator.eq(self.outputs.function.function_addr, function_addr)
            and operator.eq(self.function_ssa.function_addr, function_addr)
            and (
                self.outputs.register_roles is None
                or (
                    operator.eq(self.outputs.register_roles.function_addr, function_addr)
                    and self.outputs.register_roles.authenticates_output_facts(
                        self.outputs.facts
                    )
                )
            )
        )
        if not accounting or self.scoped_input is None:
            return accounting
        return bool(
            self.scoped_input.source_ir is self.source_ir
            and self.scoped_input.authenticates_outputs(self.effects, self.outputs, self.function_ssa)
        )

    def matches_codegen(
        self,
        current_ir: IRFunctionArtifact,
        current_ssa: SSAFunctionArtifact,
    ) -> cython.bint:
        """Return whether dynamic codegen fields still expose this projection."""
        return self.outputs.function is current_ir and self.function_ssa is current_ssa


@cython.ccall
def semantic_function_ssa_artifact_at_address_8616(
    project: object,
    function_addr: cython.longlong,
    *,
    function: object | None = None,
) -> FunctionSSAArtifactResolution8616:
    """Build or return Semantics-ready SSA for an exact supplied boundary."""
    if function is not None:
        try:
            boundary_addr = cast(_CFunctionBoundary8616, function).addr
        except AttributeError:
            boundary_addr = None
        if boundary_addr != function_addr:
            return FunctionSSAArtifactResolution8616(
                function_addr,
                FunctionSSAArtifactVerdict8616.UNKNOWN_REFUSE,
                None,
                FunctionSSAArtifactFailure8616.FUNCTION_BOUNDARY_CONFLICT,
                None,
            )
    registered = registered_function_ssa_artifact_8616(project, function_addr)
    if (
        registered.verdict is FunctionSSAArtifactVerdict8616.PROVEN
        and registered.stage is FunctionSSAArtifactStage8616.SEMANTIC
    ):
        return registered
    if registered.failure is FunctionSSAArtifactFailure8616.ARTIFACT_CONFLICT:
        return registered
    if function is None:
        function = function_boundary_at_address_8616(project, function_addr)
    if function is None:
        return FunctionSSAArtifactResolution8616(
            function_addr,
            FunctionSSAArtifactVerdict8616.UNKNOWN_REFUSE,
            None,
            FunctionSSAArtifactFailure8616.FUNCTION_NOT_FOUND,
            None,
        )
    try:
        raw_ir = build_x86_16_ir_function_artifact(project, function)
        effects, outputs, function_ssa = build_semantic_function_ssa_8616(
            project,
            function,
            ir_artifact=raw_ir,
        )
    except (AttributeError, KeyError, TypeError, ValueError):
        return FunctionSSAArtifactResolution8616(
            function_addr,
            FunctionSSAArtifactVerdict8616.UNKNOWN_REFUSE,
            None,
            FunctionSSAArtifactFailure8616.SEMANTIC_BUILD_FAILED,
            registered.stage,
        )
    if outputs.function.refusals:
        return FunctionSSAArtifactResolution8616(
            function_addr,
            FunctionSSAArtifactVerdict8616.UNKNOWN_REFUSE,
            None,
            FunctionSSAArtifactFailure8616.IR_BUILD_REFUSED,
            registered.stage,
        )
    return _publish_resolved_semantic_8616(
        project, raw_ir, effects, outputs, function_ssa
    )


@cython.ccall
def _record_semantic_output_attestation_8616(
    project: object,
    outputs: CallOutputArtifact8616,
    function_ssa: SSAFunctionArtifact | None = None,
) -> None:
    """Attest the derived semantic IR body to the generation it consumed.

    ``outputs.function`` is produced in this run from an attested raw IR
    artifact, so recording its build attestation here lets the semantic SSA
    verify declared lineage instead of minting a copied revision.
    """
    digest: object
    ssa_digest: object
    function = outputs.function
    if function.source_revision is None:
        return
    from inertia.ir.function_readiness_contracts import (
        function_artifact_body_digest_8616,
        record_function_build_attestation_8616,
    )

    digest = function_artifact_body_digest_8616(function)
    if digest is not None:
        record_function_build_attestation_8616(
            project,
            function.function_addr,
            digest,
            function.source_revision,
            "call_semantics",
        )
    if function_ssa is not None:
        ssa_digest = function_artifact_body_digest_8616(function_ssa)
        if ssa_digest is not None:
            record_function_build_attestation_8616(
                project,
                function.function_addr,
                ssa_digest,
                function.source_revision,
                "call_semantics",
                inputs=tuple(()) if digest is None else tuple((digest,)),
            )


@cython.ccall
def _publish_resolved_semantic_8616(
    project: object,
    raw_ir: IRFunctionArtifact,
    effects: CallStackEffectArtifact8616,
    outputs: CallOutputArtifact8616,
    function_ssa: SSAFunctionArtifact,
) -> FunctionSSAArtifactResolution8616:
    """Publish raw IR, semantic SSA, and the coherent projection together.

    The semantic SSA derives from ``raw_ir`` in this same build, so it carries
    the IR artifact's builder-attested source generation forward rather than
    minting a weaker publication-observed binding.
    """
    if function_ssa.source_revision is None and raw_ir.source_revision is not None:
        function_ssa = replace(function_ssa, source_revision=raw_ir.source_revision)
    _record_semantic_output_attestation_8616(project, outputs, function_ssa)
    ir_publication = publish_function_ir_artifact_8616(project, raw_ir)
    if ir_publication.verdict is not FunctionIRArtifactVerdict8616.PROVEN:
        return FunctionSSAArtifactResolution8616(
            raw_ir.function_addr,
            FunctionSSAArtifactVerdict8616.UNKNOWN_REFUSE,
            None,
            FunctionSSAArtifactFailure8616.ARTIFACT_CONFLICT,
            registered_function_ssa_artifact_8616(project, raw_ir.function_addr).stage,
        )
    projection = CallSemanticProjection8616(raw_ir, effects, outputs, function_ssa)
    retained = publish_call_semantic_projection_8616(project, projection)
    if not retained.complete:
        return FunctionSSAArtifactResolution8616(
            raw_ir.function_addr,
            FunctionSSAArtifactVerdict8616.UNKNOWN_REFUSE,
            None,
            FunctionSSAArtifactFailure8616.ARTIFACT_CONFLICT,
            registered_function_ssa_artifact_8616(project, raw_ir.function_addr).stage,
        )
    return publish_function_ssa_artifact_8616(
        project,
        function_ssa,
        FunctionSSAArtifactStage8616.SEMANTIC,
    )


def build_semantic_function_ssa_8616(
    project: object,
    function: object,
    *,
    ir_artifact: IRFunctionArtifact | None = None,
) -> tuple[CallStackEffectArtifact8616, CallOutputArtifact8616, SSAFunctionArtifact]:
    """Build function SSA only after exact CALL effects have typed outcomes."""
    from inertia.ir.vex_import import (
        build_x86_16_ir_function_artifact_identity_stable_8616 as _stable_build,
    )

    raw_ir = (
        _stable_build(project, function)
        if ir_artifact is None
        else ir_artifact
    )
    callsite_addrs = tuple(
        instruction.addr
        for block in iter(raw_ir.blocks)
        for instruction in iter(block.instrs)
        if instruction.op == "CALL" and instruction.addr is not None
    )
    summaries = build_callsite_summary_inventory_with_program_evidence_8616(
        project,
        function,
        callsite_addrs,
    )
    allocations = collect_call_stack_allocation_candidates_8616(project, raw_ir, summaries)
    return_frames = collect_return_segment_frames_8616(
        project, function,
        {address: summary.return_addr for address, summary in builtins.iter(summaries.items()) if summary.return_addr is not None},
    )
    effects = materialize_call_stack_effects_8616(
        raw_ir, summaries, project=project, allocation_candidates=allocations,
        return_segment_frames={frame.callsite_addr: frame for frame in iter(return_frames)},
    )
    if not effects.stats.closed or (
        effects.stats.classified_fact_count > 0
        and effects.stats.materialized_count == 0
    ):
        raise PipelineHardError(
            "call-stack Semantics did not retain one typed outcome per CALL",
            layer="semantics",
        )
    outputs = materialize_call_outputs_8616(effects.function, summaries)
    if not outputs.stats.closed or (
        outputs.stats.classified_fact_count > 0
        and outputs.stats.materialized_count == 0
    ):
        raise PipelineHardError(
            "call-output Semantics did not retain one typed outcome per CALL",
            layer="semantics",
        )
    register_roles = build_call_register_roles_8616(
        project,
        function,
        effects.function,
        summaries,
        outputs,
    )
    outputs = replace(outputs, register_roles=register_roles)
    return effects, outputs, build_x86_16_function_ssa(outputs.function)


@cython.ccall
def _proven_source_ir_8616(
    boundary: _CodegenBoundary8616,
) -> object:
    """Return the proven cfunc/raw/source IR triple, or None."""
    cfunc: object
    try:
        cfunc = boundary.cfunc
        raw_ir = boundary._inertia_vex_ir_artifact
    except AttributeError:
        return None
    if cfunc is None or not isinstance(cfunc.addr, int):
        return None
    if not isinstance(raw_ir, IRFunctionArtifact) or operator.ne(raw_ir.function_addr, cfunc.addr):
        return None
    try:
        source_ir = boundary._inertia_raw_vex_ir_artifact_8616
    except AttributeError:
        try:
            source_ir = boundary._inertia_call_semantic_projection_8616.source_ir
        except AttributeError:
            source_ir = raw_ir
    if not isinstance(source_ir, IRFunctionArtifact) or operator.ne(source_ir.function_addr, cfunc.addr):
        return None
    return cfunc, raw_ir, source_ir


@dataclasses.dataclass(frozen=True, )
class _NativeAttachmentSeal8616:
    """Codegen Semantics attachment identities sealed around one proof run.

    Identity-only snapshot: the proof evaluation is callback-bearing, so a
    reuse is admissible only while every attached artifact this pass
    previously produced — plus the consumed raw source — is still the
    identical object. A removed slot records ``source_present=False`` only
    for the optional raw-source attribute; every other slot must exist.
    """

    projection: CallSemanticProjection8616
    output_ir: IRFunctionArtifact
    summary: object
    function_ssa: SSAFunctionArtifact
    stage: FunctionSSAArtifactStage8616
    effects: CallStackEffectArtifact8616
    outputs: CallOutputArtifact8616
    frame: object
    source_function: object
    raw_frame: object
    raw_function_ssa: SSAFunctionArtifact
    source_present: cython.bint
    source: IRFunctionArtifact | None


@cython.ccall
def _capture_native_attachment_seal_8616(
    boundary: _CodegenBoundary8616,
) -> _NativeAttachmentSeal8616:
    """Snapshot the Semantics attachments currently exposed on the codegen."""
    try:
        source: IRFunctionArtifact | None = boundary._inertia_raw_vex_ir_artifact_8616
        source_present = True
    except AttributeError:
        source, source_present = None, False
    return _NativeAttachmentSeal8616(
        boundary._inertia_call_semantic_projection_8616,
        boundary._inertia_vex_ir_artifact,
        boundary._inertia_vex_ir_summary,
        boundary._inertia_vex_ir_function_ssa,
        boundary._inertia_vex_ir_function_ssa_stage_8616,
        boundary._inertia_call_stack_effect_artifact_8616,
        boundary._inertia_call_output_artifact_8616,
        boundary._inertia_vex_ir_frame,
        boundary._inertia_vex_ir_source_function_8616,
        boundary._inertia_raw_vex_ir_frame_8616,
        boundary._inertia_raw_vex_ir_function_ssa_8616,
        source_present,
        source,
    )


@cython.ccall
def _native_attachment_seal_current_8616(
    boundary: _CodegenBoundary8616, seal: _NativeAttachmentSeal8616,
) -> cython.bint:
    """Reverify the sealed attachment identities after the proof ran."""
    try:
        current = _capture_native_attachment_seal_8616(boundary)
    except AttributeError:
        return False
    if (current.projection is not seal.projection
            or current.output_ir is not seal.output_ir
            or current.summary is not seal.summary
            or current.function_ssa is not seal.function_ssa
            or current.stage is not seal.stage):
        return False
    if (current.effects is not seal.effects
            or current.outputs is not seal.outputs
            or current.frame is not seal.frame
            or current.source_function is not seal.source_function
            or current.raw_frame is not seal.raw_frame):
        return False
    if (current.raw_function_ssa is not seal.raw_function_ssa
            or operator.ne(current.source_present, seal.source_present)):
        return False
    return not seal.source_present or current.source is seal.source


@cython.ccall
def _native_retained_entry_current_8616(
    boundary: _CodegenBoundary8616,
    entry: NativeNearCallPipeline8616 | GuardedBootEntry8616,
    project: object,
) -> cython.bint:
    """Revalidate the constructor's native retained-entry and source chain.

    Mirrors the installed-source, scope/view/bundle and retained-identity
    checks ``scoped_call_semantic_input_8616`` performs before and after its
    own consumption, so a reused projection is admitted only while the
    identical native premise remains installed.
    """
    if _retained_input_8616(boundary) is not entry:
        return False
    if isinstance(entry, GuardedBootEntry8616):
        return entry.source_current(project)
    return (
        entry.scope.artifact is entry.bundle.artifact
        and entry.view.near_call_scope is entry.scope
        and entry._source_current(project)
    )


@cython.ccall
def _scoped_reuse_context_current_8616(
    boundary: _CodegenBoundary8616,
    entry: DeclaredEntryInput8616 | None,
    scoped: ScopedCallSemanticInput8616,
    source_ir: IRFunctionArtifact,
    *,
    project: object,
    function: object,
) -> cython.bint:
    """Check the admitted entry type and the recorded consuming context.

    Reuse admits exactly the entry types ``scoped_call_semantic_input_8616``
    can consume — ``DeclaredEntryPipeline8616``, ``GuardedBootEntry8616`` and
    ``NativeNearCallPipeline8616`` — and only while every recorded
    project/function/source and the entry scope/view/bundle identities are
    unchanged. A native entry additionally keeps the constructor's
    installed-source chain before any proof evaluation runs.
    """
    if (entry is None
            or (type(entry) is not DeclaredEntryPipeline8616 and type(entry) is not GuardedBootEntry8616
                and type(entry) is not NativeNearCallPipeline8616)):
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
                _rp_f.write("[pass] RP ctx-entry-refused entry=%s\n" % type(entry).__name__)
        return False
    if scoped.project is not project:
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
                _rp_f.write("[pass] RP ctx-project-differs\n")
        return False
    if scoped.function is not function:
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
                _rp_f.write("[pass] RP ctx-function-differs\n")
        return False
    if scoped.source_ir is not source_ir:
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
                _rp_f.write("[pass] RP ctx-source-digest-mismatch\n")
        return False
    if entry.bundle.artifact is not source_ir:
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
                _rp_f.write("[pass] RP ctx-bundle-identity-mismatch\n")
        return False
    if scoped.scope is not entry.scope or scoped.view is not entry.view:
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
                _rp_f.write("[pass] RP ctx-scope-view-differs scope=%s view=%s\n"
                            % (scoped.scope is entry.scope, scoped.view is entry.view))
        return False
    return type(entry) is DeclaredEntryPipeline8616 or (
        isinstance(entry, (NativeNearCallPipeline8616, GuardedBootEntry8616))
        and _native_retained_entry_current_8616(boundary, entry, project)
    )


@cython.ccall
def _raw_reatach_current_8616(
    boundary: _CodegenBoundary8616,
    raw_ir: IRFunctionArtifact,
    source_ir: IRFunctionArtifact,
    function_ssa: SSAFunctionArtifact,
    function: object,
) -> cython.bint:
    """Check current codegen attachments are the exact retained raw bundle.

    The raw IR pass reattaches the identical bundle surface for scoped
    entries: the raw artifact, the function it was lifted from, and the raw
    SSA. Any other attachment state means the retained projection cannot be
    restored and the ordinary constructor path must rebuild.
    """
    try:
        raw_source = boundary._inertia_raw_vex_ir_artifact_8616
        source_function = boundary._inertia_vex_ir_source_function_8616
        raw_function_ssa = boundary._inertia_raw_vex_ir_function_ssa_8616
    except AttributeError:
        return False
    return (
        raw_ir is source_ir
        and raw_source is source_ir
        and source_function is function
        and function_ssa is raw_function_ssa
    )


@dataclasses.dataclass(frozen=True, )
class _RetainedSemanticsAdmission8616:
    """Pre-proof admission for one retained Semantics projection.

    ``restore`` marks the raw-reattached context: the identical retained
    projection is still authoritative and must be reattached through the
    existing owner after fresh authentication — never republished or
    reconstructed.
    """

    entry: DeclaredEntryInput8616 | None
    seal: _NativeAttachmentSeal8616 | None
    restore: cython.bint


@cython.ccall
def _admit_retained_projection_8616(
    boundary: _CodegenBoundary8616,
    entry: DeclaredEntryInput8616 | None,
    projection: CallSemanticProjection8616,
    source_ir: IRFunctionArtifact,
    raw_ir: IRFunctionArtifact,
    function_ssa: SSAFunctionArtifact,
    *,
    project: object,
    function: object,
) -> _RetainedSemanticsAdmission8616 | None:
    """Admit reuse in the identical context or the exact raw-reatached one.

    A current raw-bundle surface may restore only the retained native
    conditional projection: declared and unscoped projections keep the
    ordinary constructor path on any attachment drift.
    """
    scoped: object
    scoped = projection.scoped_input
    codegen_identity = projection.matches_codegen(raw_ir, function_ssa)
    recorded_digest = projection.source_digest
    # Scoped proofs bind the actual raw attachments. Equal bytes cannot
    # establish which IR, source function and SSA supplied the entry.
    codegen_content = codegen_identity or (
        scoped is None and entry is None and recorded_digest is not None
        and _ir_artifact_digest_8616(raw_ir) == recorded_digest
    )
    restore = not codegen_content
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES") and not codegen_content:
        old_ir = _ir_artifact_digest_8616(projection.outputs.function)
        new_ir = _ir_artifact_digest_8616(raw_ir)
        old_ssa = _ssa_artifact_digest_8616(projection.function_ssa)
        new_ssa = _ssa_artifact_digest_8616(function_ssa)
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
            _rp_f.write(
                f"[pass] RP restore-needed ir-ident={projection.outputs.function is raw_ir}"
                f" ssa-ident={projection.function_ssa is function_ssa}"
                f" ir-digest={old_ir is not None and old_ir == new_ir}"
                f" ssa-digest={old_ssa is not None and old_ssa == new_ssa}"
                f" old-ir-d={(old_ir or 'none')[:8]} new-ir-d={(new_ir or 'none')[:8]}"
                f" old-ssa-d={(old_ssa or 'none')[:8]} new-ssa-d={(new_ssa or 'none')[:8]}\n"
            )

    if restore and not _raw_reatach_current_8616(
        boundary, raw_ir, source_ir, function_ssa, function,
    ):
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
                _rp_f.write("[pass] RP admit-refused raw-reattach\n")
        return None
    if scoped is None:
        if entry is not None or source_ir.refusals or restore:
            if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
                with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
                    _rp_f.write("[pass] RP scoped-none-refused entry=%s refusals=%d restore=%s\n"
                                % (type(entry).__name__, len(source_ir.refusals), restore))
            return None
        return _RetainedSemanticsAdmission8616(entry, None, False)
    if not _scoped_reuse_context_current_8616(
        boundary, entry, scoped, source_ir, project=project, function=function,
    ):
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
                _rp_f.write("[pass] RP admit-refused scoped-context entry=%s\n" % type(entry).__name__)
        return None
    if not isinstance(entry, (NativeNearCallPipeline8616, GuardedBootEntry8616)):
        return None if restore else _RetainedSemanticsAdmission8616(entry, None, False)
    try:
        seal = _capture_native_attachment_seal_8616(boundary)
    except AttributeError:
        return None
    return _RetainedSemanticsAdmission8616(entry, seal, restore)


#: Pinned-identity memo for IR artifact content digests (see _ir_artifact_digest_8616).
_IR_ARTIFACT_DIGEST_MEMO_8616: dict[cython.longlong, tuple[object, str]] = {}


#: Pinned-identity memo for SSA artifact content digests.
_SSA_ARTIFACT_DIGEST_MEMO_8616: dict[cython.longlong, tuple[object, str]] = {}


def _ssa_artifact_digest_8616(artifact: object) -> str | None:
    """Return one deterministic content digest for an SSA artifact, or None.

    This diagnostic never confers authority. Native pointer payloads raise
    ValueError during pickling and leave the digest unavailable.
    """
    import pickle as _cse_pickle

    identity = id(artifact)
    cached = _SSA_ARTIFACT_DIGEST_MEMO_8616.get(identity)
    if cached is not None and cached[0] is artifact:
        return cached[1]
    try:
        digest = hashlib.sha256(_cse_pickle.dumps(artifact, protocol=5)).hexdigest()
    except (_cse_pickle.PicklingError, ValueError, TypeError, AttributeError, RecursionError):
        return None
    if len(_SSA_ARTIFACT_DIGEST_MEMO_8616) > 16:
        _SSA_ARTIFACT_DIGEST_MEMO_8616.clear()
    _SSA_ARTIFACT_DIGEST_MEMO_8616[identity] = (artifact, digest)
    return digest


def _scoped_projection_store_8616(project: object) -> dict:
    """Return the project-level content-keyed scoped projection store.

    Scoped (declared-premise) projections are deliberately never published
    to the universal registries; this store only offers reuse candidates
    inside one project's lifetime, keyed by (function addr, source IR
    digest). Admission still runs the full boundary-context proof before
    any reuse, so a candidate is only a candidate. Only the store path may
    create the dictionary: a lookup that misses stays read-only.
    Dynamic boundary: ``project`` is a third-party angr Project and the store
    is attached metadata, so the accessor has to use ``getattr``.
    """
    store = getattr(project, "_inertia_scoped_projection_store_8616", None)
    if not isinstance(store, dict):
        store = {}
        cast(Any, project)._inertia_scoped_projection_store_8616 = store
    return store


def _scoped_projection_candidate_8616(project: object, key: tuple) -> object:
    """Return one stored scoped projection for a key without mutating the project.

    A miss returns ``None`` and must not attach a store: a refused or unproved
    source stops before any build or publication, and the project's state has
    to stay exactly what it was (``INERTIA_DEBUG_PASS_TIMES`` still reports
    the lookup).

    Dynamic boundary: ``project`` is a third-party angr Project and the store
    is attached metadata, so the read-only lookup has to use ``getattr``.
    """
    store = getattr(project, "_inertia_scoped_projection_store_8616", None)
    known_store: dict = store if isinstance(store, dict) else {}
    candidate = known_store.get(key)
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
            _rp_f.write(
                f"[pass] STORE lookup fn={key[0]:#x} id(proj)={id(project):#x} "
                f"entries={len(known_store)} hit={isinstance(candidate, CallSemanticProjection8616)}\n"
            )
    return candidate


def _try_restore_projection_from_store_8616(
    project: object, boundary: _CodegenBoundary8616, source_ir: IRFunctionArtifact,
) -> bool:
    """Offer a digest-equal scoped projection as the boundary candidate.

    Attaching only restores the boundary attributes; the existing
    ``_reusable_projection_8616`` admission still decides actual reuse
    against the current consuming context, and a refused candidate is
    overwritten by the next full build's publication. A miss attaches
    nothing and leaves the project untouched.
    """
    if getattr(boundary, "_inertia_call_semantic_projection_8616", None) is not None:
        return False
    digest = _ir_artifact_digest_8616(source_ir)
    if digest is None:
        return False
    projection = _scoped_projection_candidate_8616(project, (source_ir.function_addr, digest))
    if not isinstance(projection, CallSemanticProjection8616):
        return False
    _attach_semantic_artifacts_8616(boundary, projection)
    return True


def _store_projection_on_project_8616(
    project: object, source_ir: IRFunctionArtifact, projection: CallSemanticProjection8616,
) -> None:
    """Retain one scoped projection for digest-keyed reuse within this project."""
    digest = _ir_artifact_digest_8616(source_ir)
    if digest is None:
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
                _rp_f.write(f"[pass] STORE digest-none fn={source_ir.function_addr:#x}\n")
        return
    store = _scoped_projection_store_8616(project)
    if len(store) > 16:
        store.clear()
    store[(source_ir.function_addr, digest)] = projection
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
            _rp_f.write(
                f"[pass] STORE stored fn={source_ir.function_addr:#x} key={digest[:8]} "
                f"id(proj)={id(project):#x} proj-id={id(projection):#x}\n"
            )


def _ir_artifact_digest_8616(artifact: IRFunctionArtifact) -> str | None:
    """Return one deterministic content digest for an IR artifact, or None.

    A structural hash over the frozen dataclass tree is value-deterministic
    for equal artifacts built separately (the same property the pickle codec
    relied on, without serializing the 79-block CMP16 main artifact — the
    pickle digest alone cost 9.1s per regeneration). Unknown node kinds
    return None so callers fall back to the identity comparison instead of
    guessing. The memo pins the artifact so its id cannot be reused while
    the entry lives.
    """
    identity = id(artifact)
    cached = _IR_ARTIFACT_DIGEST_MEMO_8616.get(identity)
    if cached is not None and cached[0] is artifact:
        return cached[1]
    hasher = hashlib.sha256()
    if not _structural_digest_feed_8616(artifact, hasher, 0):
        return None
    digest = hasher.hexdigest()
    if len(_IR_ARTIFACT_DIGEST_MEMO_8616) > 16:
        _IR_ARTIFACT_DIGEST_MEMO_8616.clear()
    _IR_ARTIFACT_DIGEST_MEMO_8616[identity] = (artifact, digest)
    return digest


def _structural_digest_feed_8616(node: object, hasher: object, depth: cython.longlong) -> cython.bint:
    """Feed one node's structural identity into a hasher; False on unknown kind."""
    item: object
    if depth > 64:
        return False
    if node is None or node is True or node is False:
        hasher.update(b"!" + repr(node).encode())
        return True
    if isinstance(node, (int, float, str, bytes, bytearray)):
        hasher.update(b"@" + type(node).__name__.encode() + b":")
        hasher.update(repr(node).encode() if not isinstance(node, (bytes, bytearray)) else bytes(node))
        return True
    if isinstance(node, enum.Enum):
        # Enums are immutable named identities; module-qualified name is
        # their exact structural content.
        hasher.update(b"#" + type(node).__module__.encode() + b"."
                      + type(node).__name__.encode() + b":"
                      + node.name.encode())
        return True
    if isinstance(node, (tuple, list, frozenset, set)):
        hasher.update(b"[" + type(node).__name__.encode() + b":" + str(len(node)).encode() + b"]")
        for item in iter(node):
            if not _structural_digest_feed_8616(item, hasher, depth + 1):
                return False
        return True
    if isinstance(node, dict):
        hasher.update(b"{" + str(len(node)).encode() + b"}")
        for key in sorted(node, key=repr):
            if not _structural_digest_feed_8616(key, hasher, depth + 1):
                return False
            if not _structural_digest_feed_8616(node[key], hasher, depth + 1):
                return False
        return True
    fields = getattr(node, "__dataclass_fields__", None)
    if isinstance(fields, dict) and type(node).__module__.startswith("inertia."):
        # Every owned dataclass is structurally digestible: its fields are
        # primitives, containers, or further owned dataclasses. Third-party
        # objects (angr/codegen boundaries) intentionally fall through to
        # the refused branch so the digest never guesses foreign structure.
        hasher.update(b"<" + node.__class__.__name__.encode() + b">")
        for name in sorted(fields):
            if not _structural_digest_feed_8616(getattr(node, name), hasher, depth + 1):
                return False
        return True
    return False


@cython.ccall
def _reusable_projection_8616(
    boundary: _CodegenBoundary8616,
    source_ir: IRFunctionArtifact,
    raw_ir: IRFunctionArtifact,
    *, project: object, function: object,
) -> cython.bint:
    """Reauthenticate retained Semantics only in the identical consuming context."""
    admission: object
    existing_stage = None
    existing_ssa = None
    try:
        existing_projection = boundary._inertia_call_semantic_projection_8616
        existing_stage = boundary._inertia_vex_ir_function_ssa_stage_8616
        existing_ssa = boundary._inertia_vex_ir_function_ssa
    except AttributeError:
        existing_projection = None
    if not (
        isinstance(existing_projection, CallSemanticProjection8616)
        and (
            existing_projection.source_ir is source_ir
            or _ir_artifact_digest_8616(existing_projection.source_ir)
            == _ir_artifact_digest_8616(source_ir)
        )
        and existing_stage is FunctionSSAArtifactStage8616.SEMANTIC
    ):
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
                _rp_f.write("[pass] RP gate-refused proj=%s stage=%s digest-ok=%s\n"
                            % (type(existing_projection).__name__, existing_stage,
                               (existing_projection is not None
                                and _ir_artifact_digest_8616(existing_projection.source_ir)
                                == _ir_artifact_digest_8616(source_ir))))
        return False
    _retained = _retained_input_8616(boundary)
    admission = _admit_retained_projection_8616(
        boundary,
        _retained,
        existing_projection,
        source_ir,
        raw_ir,
        existing_ssa,
        project=project,
        function=function,
    )
    if admission is None:
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _rp_f:
                _rp_f.write("[pass] RP admission-None entry=%s scoped=%s\n"
                            % (type(_retained).__name__,
                               type(existing_projection.scoped_input).__name__))
        return False
    if not existing_projection.complete:
        raise PipelineHardError(
            "cached call Semantics projection has incomplete evidence accounting",
            layer="semantics",
        )
    entry = admission.entry
    if isinstance(entry, (NativeNearCallPipeline8616, GuardedBootEntry8616)) and (
        admission.seal is None
        or not _native_retained_entry_current_8616(boundary, entry, project)
        or not _native_attachment_seal_current_8616(boundary, admission.seal)
    ):
        raise PipelineHardError(
            "native call Semantics premise changed during reauthentication",
            layer="semantics",
        )
    # No publication may precede the accounting and attachment checks.
    # Even a legitimate raw reattachment changes the very slots sealed above.
    if admission.restore or existing_projection.function_ssa is not existing_ssa:
        _attach_semantic_artifacts_8616(boundary, existing_projection)
    if admission.restore:
        _record_function_info_8616(
            function,
            existing_projection.outputs,
            existing_projection.effects,
            existing_projection.function_ssa,
        )
    return True


@cython.ccall
def _published_function_ssa_8616(
    project: object,
    function_ssa: SSAFunctionArtifact,
    outputs: CallOutputArtifact8616,
    function_addr: cython.longlong,
) -> SSAFunctionArtifact:
    """Publish the SSA artifact to the project registry when unrefused."""
    if outputs.function.refusals:
        return function_ssa
    if (
        function_ssa.source_revision is None
        and outputs.function.source_revision is not None
    ):
        function_ssa = replace(function_ssa, source_revision=outputs.function.source_revision)
    _record_semantic_output_attestation_8616(project, outputs, function_ssa)
    publication = publish_function_ssa_artifact_8616(
        project,
        function_ssa,
        FunctionSSAArtifactStage8616.SEMANTIC,
    )
    if (
        publication.verdict is not FunctionSSAArtifactVerdict8616.PROVEN
        or publication.artifact is None
    ):
        raise PipelineHardError(
            "Semantics function SSA conflicts with the project registry",
            layer="semantics",
            details={
                "function_addr": function_addr,
                "failure": None
                if publication.failure is None
                else publication.failure.value,
                "stage": None
                if publication.stage is None
                else publication.stage.value,
            },
        )
    return publication.artifact


@cython.ccall
def _publish_semantic_artifacts_8616(
    project: object,
    boundary: _CodegenBoundary8616,
    source_ir: IRFunctionArtifact,
    effects: CallStackEffectArtifact8616,
    outputs: CallOutputArtifact8616,
    function_ssa: SSAFunctionArtifact,
    *, scoped_input: ScopedCallSemanticInput8616 | None = None,
) -> None:
    """Publish all Semantics artifacts onto codegen and the project."""
    projection = CallSemanticProjection8616(
        source_ir, effects, outputs, function_ssa, scoped_input,
        source_digest=_ir_artifact_digest_8616(source_ir),
    )
    if scoped_input is not None:
        if not projection.complete:
            raise PipelineHardError("conditional call projection failed revalidation", layer="semantics")
        _attach_semantic_artifacts_8616(boundary, projection)
        # The conditional projection is never published to the universal
        # registries; record its production as the IR lifecycle evidence so
        # downstream stage admission can authenticate the declared authority
        # without a registry body. Outputs are the exact attached objects;
        # replacing either invalidates every recorded dependent stage. The
        from inertia.ir.function_readiness_contracts import FunctionLifecycleStage8616
        from inertia.pipeline.function_readiness import record_function_stage_evidence_8616

        record_function_stage_evidence_8616(
            project,
            source_ir.function_addr,
            FunctionLifecycleStage8616.IR,
            producer="x86_16_scoped_call_semantic_pipeline",
            outputs=(source_ir, function_ssa),
        )
        return
    ir_publication = publish_function_ir_artifact_8616(project, source_ir)
    if ir_publication.verdict is not FunctionIRArtifactVerdict8616.PROVEN:
        raise PipelineHardError(
            "Semantics raw IR conflicts with retained evidence",
            layer="semantics",
            details={"function_addr": source_ir.function_addr,
                     "failure": None if ir_publication.failure is None else ir_publication.failure.value},
        )
    publication = publish_call_semantic_projection_8616(project, projection)
    if not publication.complete:
        raise PipelineHardError(
            "Semantics call projection conflicts with retained evidence",
            layer="semantics",
            details={"function_addr": source_ir.function_addr,
                     "failure": None if publication.failure is None else publication.failure.value},
        )
    _attach_semantic_artifacts_8616(boundary, projection)


@cython.ccall
def _attach_semantic_artifacts_8616(
    boundary: _CodegenBoundary8616, projection: CallSemanticProjection8616,
) -> None:
    """Attach the same typed projection while keeping publication policy separate."""
    effects, outputs, function_ssa = projection.effects, projection.outputs, projection.function_ssa
    boundary._inertia_vex_ir_artifact = outputs.function
    boundary._inertia_vex_ir_summary = outputs.function.summary
    boundary._inertia_vex_ir_function_ssa = function_ssa
    boundary._inertia_vex_ir_function_ssa_stage_8616 = FunctionSSAArtifactStage8616.SEMANTIC
    boundary._inertia_call_stack_effect_artifact_8616 = effects
    boundary._inertia_call_output_artifact_8616 = outputs
    boundary._inertia_call_semantic_projection_8616 = projection
    # Restore proofs prove the exact artifact they were built from: the ones this codegen
    # already carries are proved again for the artifact attached here (Alias owner).
    refresh_x86_16_stack_restore_proofs_8616(boundary)


@cython.ccall
def _record_function_info_8616(
    function: object,
    outputs: CallOutputArtifact8616,
    effects: CallStackEffectArtifact8616,
    function_ssa: SSAFunctionArtifact,
) -> None:
    """Mirror Semantics artifacts into the function's info dict."""
    typed_function = cast(_FunctionBoundary8616, function)
    try:
        info: MutableMapping[str, object] | None = typed_function.info
    except AttributeError:
        info = None
    if isinstance(info, MutableMapping):
        info["x86_16_vex_ir_artifact"] = outputs.function.to_dict()
        info["x86_16_vex_ir_summary"] = dict(outputs.function.summary)
        info["x86_16_vex_ir_function_ssa"] = function_ssa.to_dict()
        info["x86_16_vex_ir_function_ssa_stage"] = (
            FunctionSSAArtifactStage8616.SEMANTIC.value
        )
        info["x86_16_call_stack_effects"] = effects.to_dict()
        info["x86_16_call_outputs"] = outputs.to_dict()


def _entry_jump_diagnostics_8616(source: IRFunctionArtifact) -> dict[str, object]:
    """Report path refusals and the separate call census without inferring causal links."""
    summary = source.summary
    if not isinstance(summary, dict):
        return {}
    domain = summary.get("entry_jump_domain")
    if not isinstance(domain, dict):
        return {}
    return {
        "entry_jump_refusals": domain.get("refusals"),
        "entry_call_failures": summary.get("entry_call_failures"),
    }


@cython.ccall
def apply_x86_16_call_stack_effects_8616(project: object, codegen: object) -> cython.bint:
    """Replace raw function SSA with the Semantics-enriched production artifact."""
    proven: object
    resolved: object
    scoped_input: object
    boundary = cast(_CodegenBoundary8616, codegen)
    import os as _cse2_os
    _cse2_dbg = _cse2_os.environ.get("INERTIA_DEBUG_PASS_TIMES")
    proven = _proven_source_ir_8616(boundary)
    if proven is None:
        if _cse2_dbg:
            with open(_cse2_dbg, "a") as _cse2_f:
                _cse2_f.write("[pass] CSE-entry fn=%s early=no-proven-source\n" % (
                    hex(getattr(getattr(boundary, "cfunc", None), "addr", 0) or 0),))
        return False
    cfunc, raw_ir, source_ir = proven
    resolved = codegen_function_8616(project, codegen)
    if resolved is None:
        if _cse2_dbg:
            with open(_cse2_dbg, "a") as _cse2_f:
                _cse2_f.write("[pass] CSE-entry fn=%#x early=no-function\n" % cfunc.addr)
        return False
    function, _function_addr = resolved
    entry = _retained_input_8616(codegen)
    if _cse2_dbg:
        with open(_cse2_dbg, "a") as _cse2_f:
            _cse2_f.write("[pass] CSE-entry fn=%#x entry=%s proj-attached=%s\n" % (
                cfunc.addr, type(entry).__name__,
                getattr(boundary, "_inertia_call_semantic_projection_8616", None) is not None))
    if type(entry) is UnprovedDeclaredEntry8616:
        if (
            entry.bundle.artifact is not source_ir
            or entry.view.source_artifact is not source_ir
            or raw_ir is not source_ir
            or entry.view.boundary.project is not project
        ):
            raise PipelineHardError(
                "unproved declared entry lost its authenticated raw source",
                layer="semantics", function_addr=cfunc.addr,
            )
        # No entry premise authorizes semantic enrichment or universal
        # publication. Keep the raw SSA and every unresolved effect attached.
        return False
    import os as _cse_os
    if _cse_os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(_cse_os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _cse_f:
            _cse_f.write("[pass] CSE check-reuse wall=%.2f\n" % __import__("time").perf_counter())
    _try_restore_projection_from_store_8616(project, boundary, source_ir)
    if _reusable_projection_8616(
        boundary, source_ir, raw_ir, project=project, function=function,
    ):
        if _cse_os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(_cse_os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _cse_f:
                _cse_f.write("[pass] CSE reused wall=%.2f\n" % __import__("time").perf_counter())
        return False
    if _cse_os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(_cse_os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _cse_f:
            _cse_f.write("[pass] CSE store-miss wall=%.2f\n" % __import__("time").perf_counter())
    scoped_input = scoped_call_semantic_input_8616(project, codegen, function, source_ir)
    if source_ir.refusals and scoped_input is None:
        # Import already retained the failure; no derived publication can
        # establish semantics for this source or erase its refusal evidence.
        raise PipelineHardError(
            "Semantics source IR contains retained refusals",
            layer="semantics",
            details={
                "function_addr": source_ir.function_addr,
                "failure": FunctionIRArtifactFailure8616.ARTIFACT_REFUSED.value,
                "refusals": [refusal.to_dict() for refusal in iter(source_ir.refusals)],
                **_entry_jump_diagnostics_8616(source_ir),
            },
        )
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _cse_f:
            _cse_f.write("[pass] CSE pre-build wall=%.2f scoped=%s\n" % (time.perf_counter(), scoped_input is not None))
    effects, outputs, function_ssa = build_semantic_function_ssa_8616(
        project,
        function,
        ir_artifact=source_ir if scoped_input is None else scoped_input.input_ir,
    )
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _cse_f:
            _cse_f.write("[pass] CSE post-build wall=%.2f\n" % time.perf_counter())
    if scoped_input is None:
        function_ssa = _published_function_ssa_8616(project, function_ssa, outputs, cfunc.addr)
    _cse_t0 = time.perf_counter()
    _publish_semantic_artifacts_8616(
        project, boundary, source_ir, effects, outputs, function_ssa, scoped_input=scoped_input,
    )
    _cse_t1 = time.perf_counter()
    _store_projection_on_project_8616(
        project, source_ir,
        cast(_CodegenBoundary8616, boundary)._inertia_call_semantic_projection_8616,
    )
    _cse_t2 = time.perf_counter()
    _record_function_info_8616(function, outputs, effects, function_ssa)
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _cse_f:
            _cse_f.write("[pass] CSE publish=%.2f store=%.2f record=%.2f\n" % (
                _cse_t1 - _cse_t0, _cse_t2 - _cse_t1, time.perf_counter() - _cse_t2))
    return False


__all__ = [
    "apply_x86_16_call_stack_effects_8616",
    "build_semantic_function_ssa_8616",
]
