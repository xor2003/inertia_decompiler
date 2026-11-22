"""Regression control: post-capture project-property mutation at the seal.

Layer: tests.
Responsibility: pin that the FINAL application seal's fresh source digest
refuses artifact mutations delivered through the post-capture deadline
read — the exact gap that rejected deriving the digest from the shared
post-callback caller-graph facts. ``direct_evidence_deadline_expired_8616``
reads ``project._inertia_direct_evidence_deadline_8616`` dynamically, so a
project property may legitimately mutate the artifact after authentication's
last graph capture; only a fresh digest observes it.
"""

from __future__ import annotations

import pytest

import inertia.ir.entry_jump_domain as ejd
from inertia.ir import near_call_jump_scope as ncjs
from inertia.ir.direct_evidence_deadline import (
    direct_evidence_deadline_expired_8616 as _original_deadline_check,
)
from inertia.ir.source_graph_binding import (
    capture_immutable_source_graph_facts_8616,
)
from tests.ir.test_scoped_application_final_seal import _native_view


def _pins(view, scope) -> object:
    """Admission pins exactly as the real FINAL seal records them."""
    binding = view.proof.source_binding
    return ejd._ApplicationInputPins8616(
        binding,
        binding.digest,
        view.source_artifact.function_addr,
        view.proof.admitted,
        scope,
    )


def test_final_seal_accepts_unchanged_artifact() -> None:
    """Control: the real seal admits the unchanged proved surface."""
    _, scope, view = _native_view()
    assert not ejd._final_application_seal_refused_8616(
        view.source_artifact, view.proof, _pins(view, scope)
    )


def test_final_seal_refuses_post_capture_deadline_mutation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mutation after the post-callback capture must refuse via fresh digest.

    ``authenticate_near_call_jump_scope_8616`` calls the deadline check both
    before staging and inside ``_final_target_census_seal_8616`` — the second
    call is the only one after the post-callback ``shared_after`` capture.
    A spy on the real cross-module ``capture_immutable_source_graph_facts_8616``
    binding (delegating, not replacing; the compiled module resolves it via
    its imported binding at call time) arms the mutation only once the
    post-callback capture has actually completed, so the mutation provably
    lands inside the gap where a shared-facts digest would be stale.
    """
    _, scope, view = _native_view()
    artifact = view.source_artifact
    instruction = next(
        i for b in artifact.blocks for i in b.instrs if i.op != "CALL"
    )

    real_capture = ncjs.capture_immutable_source_graph_facts_8616
    captures: list[object] = []

    def spy_capture(
        function_addr: object, blocks: object, refusals: object
    ) -> object:
        result = real_capture(function_addr, blocks, refusals)
        captures.append(result)
        return result

    monkeypatch.setattr(
        ncjs, "capture_immutable_source_graph_facts_8616", spy_capture
    )

    deadline_calls = {"n": 0}
    armed_after_capture = {"fired": False}

    def deadline_then_mutate(project: object) -> bool:
        result = _original_deadline_check(project)
        deadline_calls["n"] += 1
        if len(captures) >= 2:
            object.__setattr__(instruction, "op", "CHANGED")
            armed_after_capture["fired"] = True
        return result

    monkeypatch.setattr(
        ncjs, "direct_evidence_deadline_expired_8616", deadline_then_mutate
    )

    assert ejd._final_application_seal_refused_8616(
        artifact, view.proof, _pins(view, scope)
    )
    # Authentication's real post-callback capture completed on the unmutated
    # graph before the mutation fired — the stale candidate facts diverge
    # from the current surface exactly as the rejected design would miss.
    assert len(captures) == 2
    assert armed_after_capture["fired"]
    assert captures[1] != capture_immutable_source_graph_facts_8616(
        artifact.function_addr, artifact.blocks, artifact.refusals
    )
