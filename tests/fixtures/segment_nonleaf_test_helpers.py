"""Typed fixture construction and counters for call-dependency proof controls.

Layer: Tests.
Responsibility: construct registered evidence and measure bounded validation.
"""

from __future__ import annotations

import io
from dataclasses import replace
from types import SimpleNamespace

import angr

import inertia.ir.segment_call_preservation as call_preservation
import inertia.ir.segment_effect_closure as effect_closure
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.frontend_caller_return_use_program import (
    current_caller_return_use_program_evidence_8616,
)
from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    DecodedDirectCallsite8616,
    DecodedDirectCallsiteIndex8616,
    DecodedDirectCallsiteIndexStats8616,
)
from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
from inertia.ir import (
    IRBlock,
    IRFunctionArtifact,
    IRInstr,
    IRValue,
    MemSpace,
    build_x86_16_segment_state_artifact,
)
from inertia.ir.function_ir_registry import publish_function_ir_artifact_8616
from inertia.ir.ir_boundary_cfg import IRBoundaryCoverageResult8616, prove_ir_boundary_coverage_8616
from inertia.ir.segment_call_preservation import SegmentCallPreservationResult8616 as PreservationResult
from inertia.ir.segment_effect_closure import SegmentEffectClosureFailure8616
from inertia.ir.segment_effect_closure import SegmentEffectClosureResult8616 as ClosureResult
from inertia.ir.segment_state import SegmentStateArtifact
from inertia.ir.vex_import import build_x86_16_ir_function_artifact
from inertia.semantics.callsite_summary import caller_return_use_program_scope_8616


def _mov_seg(register: str, const: int, addr: int) -> IRInstr:
    """Build one constant segment-register write instruction."""
    return IRInstr(
        "MOV",
        IRValue(MemSpace.REG, name=register, size=2),
        (IRValue(MemSpace.CONST, const=const, size=2),),
        addr=addr,
    )


def _call(target: int, site: int) -> IRInstr:
    """Build one CONST-target near CALL instruction."""
    return IRInstr("CALL", None, (IRValue(MemSpace.CONST, const=target, size=2),), addr=site)


def _ret(addr: int) -> IRInstr:
    """Build one RET terminator."""
    return IRInstr("RET", None, (), addr=addr)


def _single_block_artifact(addr: int, instrs: tuple[IRInstr, ...]) -> IRFunctionArtifact:
    """Build a one-block function artifact ending in RET."""
    return IRFunctionArtifact(addr, (IRBlock(addr, instrs=instrs),))


def _decoded_coverage(
    project: angr.Project, start: int, end: int,
) -> IRBoundaryCoverageResult8616:
    """Import, publish, and cover the exact function decoded from this image."""
    boundary = exact_function_range_boundary_8616(project, start, end)
    assert boundary is not None
    artifact = build_x86_16_ir_function_artifact(project, boundary)
    publish_function_ir_artifact_8616(project, artifact)
    coverage = prove_ir_boundary_coverage_8616(project, boundary, artifact)
    assert coverage.complete, coverage.failure
    return coverage


def _index(*entries: tuple[int, int, int]) -> DecodedDirectCallsiteIndex8616:
    """Build a closed decoded index from (caller_start, site, target) rows."""
    by_target: dict[int, list[DecodedDirectCallsite8616]] = {}
    for caller_start, site, target in entries:
        entry = DecodedDirectCallsite8616(
            caller_start, (SimpleNamespace(address=site),), 0, site, target,
        )
        by_target.setdefault(target, []).append(entry)
    count = len(entries)
    return DecodedDirectCallsiteIndex8616(
        {target: tuple(items) for target, items in by_target.items()},
        DecodedDirectCallsiteIndexStats8616(count, count, count, count, 0),
    )


def _as_complete(proof: PreservationResult) -> PreservationResult:
    """Fabricate a closed-accounting result for cyclic/budget-only fixtures.

    Revalidation always recomputes live evidence, so relaxing only the stored
    fields cannot launder a verdict; it only lets traversal reach the cycle
    or budget edge being tested.
    """
    return replace(
        proof, failure=None,
        classified_fact_count=1, materialized_count=1, failure_count=0,
    )


class _Chain:
    """Bottom-up proved caller -> mid -> leaf fixture for the typed module."""

    def __init__(self) -> None:
        """Decode the three functions and prove the mid -> leaf edge."""
        image = bytearray(0x2006)
        call_next_and_return = bytes.fromhex("E8 FD 0F C3")
        image[0:4] = call_next_and_return
        image[0x1000:0x1004] = call_next_and_return
        image[0x2000:] = bytes.fromhex("B8 00 B8 8E C0 C3")  # mov ax, 0xb800; mov es, ax; ret
        self.project = angr.Project(
            io.BytesIO(image),
            main_opts={"backend": "blob", "arch": Arch86_16(), "base_addr": 0x1000, "entry_point": 0x1000},
            auto_load_libs=False,
            simos="DOS",
        )
        self.cov_leaf = _decoded_coverage(self.project, 0x3000, 0x3006)
        self.cov_mid = _decoded_coverage(self.project, 0x2000, 0x2004)
        self.cov_root = _decoded_coverage(self.project, 0x1000, 0x1004)
        self.root = self.cov_root.artifact
        self.mid = self.cov_mid.artifact
        self.leaf = self.cov_leaf.artifact
        ranges = ((0x1000, 0x1004), (0x2000, 0x2004))
        with caller_return_use_program_scope_8616(self.project, ranges):
            evidence = current_caller_return_use_program_evidence_8616(self.project, ranges)
        assert evidence is not None and evidence.callsites.stats.closed
        self.index = evidence.callsites
        self.leaf_closure = effect_closure.prove_segment_effect_closure_8616(
            self.cov_leaf, build_x86_16_segment_state_artifact(self.leaf),
        )
        self.mid_leaf_proof = call_preservation.prove_segment_call_preservation_8616(
            self.cov_mid, self.leaf_closure, self.index, 0x2000,
        )
        assert self.mid_leaf_proof.complete, self.mid_leaf_proof.failure

    def mid_closure(
        self, proofs: tuple[PreservationResult, ...] | None = None,
    ) -> ClosureResult:
        """Build the mid closure over a state carrying the given proofs."""
        if proofs is None:
            proofs = (self.mid_leaf_proof,)
        state = build_x86_16_segment_state_artifact(self.mid, call_preservations=proofs)
        return effect_closure.prove_segment_effect_closure_8616(self.cov_mid, state)

    def mid_closure_with_state(self, state: SegmentStateArtifact) -> ClosureResult:
        """Retain the recorded mid census over a fabricated supplied state."""
        return replace(self.mid_closure(), state=state)

    def root_proof(
        self, mid_closure: ClosureResult | None = None,
    ) -> PreservationResult:
        """Prove root -> mid for the given (or default) mid closure."""
        if mid_closure is None:
            mid_closure = self.mid_closure()
        return call_preservation.prove_segment_call_preservation_8616(
            self.cov_root, mid_closure, self.index, 0x1000,
        )


class _EvidenceCalls:
    """Count real local-closure evidence evaluations in the typed module."""

    def __init__(self) -> None:
        self.count = 0
        self._real = effect_closure._closure_evidence_8616

    def __enter__(self) -> _EvidenceCalls:
        """Count actual local evidence evaluations until scope exit."""
        real = self._real

        def counted(
            coverage: IRBoundaryCoverageResult8616,
            state: SegmentStateArtifact,
        ) -> tuple[SegmentEffectClosureFailure8616 | None, tuple[int, ...], tuple[int, ...]]:
            self.count += 1
            return real(coverage, state)

        effect_closure._closure_evidence_8616 = counted
        return self

    def __exit__(self, *exc: object) -> bool:
        """Restore the evaluator and propagate any test exception."""
        effect_closure._closure_evidence_8616 = self._real
        return False
