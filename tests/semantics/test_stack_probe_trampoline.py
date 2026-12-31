"""A guarded probe can consume only its own verified indirect return."""

from dataclasses import replace
from types import SimpleNamespace

import pytest

from inertia.cli.project_loading import _build_project_from_bytes
from inertia.ir.vex_import import IRImportRefusalReason8616
from inertia.semantics.callee_stack_effects import _only_probe_return_pending_8616, stack_probe_trampoline_proof_8616
from inertia.semantics.compiler_helpers import identify_x86_16_compiler_helper_at_8616

pytestmark = pytest.mark.decompiler


@pytest.mark.parametrize("tail", ["ffe1", "ffe3", "ffd1"])
def test_probe_retains_dynamic_return_in_coverage(tail: str) -> None:
    """The helper template binds JMP CX but cannot authorize JMP BX or CALL CX."""
    code = bytes.fromhex("b80400 e80100 c3 598bdc2bd8720a3b1eb60072048be3" + tail + "ebfe")
    project = _build_project_from_bytes(code, base_addr=0x1000, entry_point=0x1000)
    summary = SimpleNamespace(callsite_addr=0x1003, return_addr=0x1006, target_addr=0x1007)
    proof = stack_probe_trampoline_proof_8616(project, summary, 4)
    if tail != "ffe1":
        assert proof is None
        return
    assert proof is not None
    assert not proof.body.coverage.complete
    marker, = proof.body.coverage.artifact.refusals
    assert marker.kind is IRImportRefusalReason8616.INDIRECT_TERMINAL_PENDING
    artifact = proof.body.coverage.artifact
    evidence = identify_x86_16_compiler_helper_at_8616(project, summary.target_addr)
    assert _only_probe_return_pending_8616(artifact, evidence)
    assert not _only_probe_return_pending_8616(replace(artifact, refusals=(marker, marker)), evidence)
    assert not _only_probe_return_pending_8616(artifact, replace(evidence, matched_bytes=evidence.matched_bytes - 1))
