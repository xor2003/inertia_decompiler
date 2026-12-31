"""The path census binds a retained block under the status-flag policy it was lifted in.

The authoritative importer omits CFG-proven dead status-flag writes only inside a
function's status-flag lift context. A retained artifact lifted there never equals
the architectural re-derivation a consumer replays after that context closed, so
the census binds the ambient view first and the function's published policy once.
"""

from __future__ import annotations

import io
import time
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import angr
import pytest

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
from inertia.frontend.x86_16.lift_86_16 import Lifter86_16  # noqa: F401
from inertia.ir import real16_invocation_domain as owner
from inertia.ir import vex_import as vex
from inertia.ir.core import IRFunctionArtifact, IRInstr
from inertia.ir.real16_invocation_domain import Real16InvocationFailure8616
from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616
from inertia.ir.status_flag_lift_context import (
    StatusFlagLiftArtifactSource8616,
    active_status_flag_lift_context_8616,
    cfg_status_flag_dead_write_mask_8616,
    resolve_status_flag_lift_artifact_8616,
)

pytestmark = pytest.mark.decompiler

#: ``sub sp, 0x14`` writes every status flag and the next instruction is a
#: near CALL: the flags stay live up to the block end (a block-local pass keeps
#: them), while the function CFG proves the ``sub ax, ax`` after the call
#: overwrites them before any consumer. The callee at ``0x1010`` is a bare ``ret``.
CODE = bytes.fromhex("83ec14 e80a00 29c0 c3") + b"\x90" * 7 + b"\xc3"
HEAD = 0x1000
CALLER_END = HEAD + 9


def _project_function() -> tuple[angr.Project, Any]:
    """Build the blob caller/callee pair with knowledge-base entries and a recovered CFG."""
    project = angr.Project(
        io.BytesIO(CODE),
        main_opts={
            "backend": "blob",
            "arch": Arch86_16(),
            "base_addr": HEAD,
            "entry_point": HEAD,
        },
        simos="DOS",
    )
    cfg = project.analyses.CFGFast(
        start_at_entry=False,
        function_starts=[HEAD, 0x1010],
        regions=[(HEAD, HEAD + len(CODE))],
        normalize=True,
        force_complete_scan=False,
    )
    return project, cfg.functions[HEAD]


def _raw_blocks(project: angr.Project, boundary: Any) -> tuple[object, ...]:
    """Lift the boundary's unchanged raw blocks through the canonical census producers."""
    return vex._census_raw_native_blocks_8616(project, boundary)


def _lifted_views() -> tuple[angr.Project, Any, Any, Any, Any]:
    """Return the project, function, boundary, architectural and suppressed entry blocks."""
    project, function = _project_function()
    boundary = exact_function_range_boundary_8616(project, HEAD, CALLER_END)
    assert boundary is not None
    architectural = _raw_blocks(project, boundary)[0]
    with active_status_flag_lift_context_8616(project, function) as session:
        assert [candidate.instruction_address for candidate in session.candidates] == [HEAD]
        suppressed = _raw_blocks(project, boundary)[0]
    assert architectural.addr == suppressed.addr == HEAD
    assert len(architectural.instrs) > len(suppressed.instrs)
    return project, function, boundary, architectural, suppressed


def _census_ctx(project: angr.Project, boundary: Any, native: Any) -> SimpleNamespace:
    """Build the census state one path-block binding consumes."""
    return SimpleNamespace(
        project=project,
        native_blocks={HEAD: {HEAD: native}},
        native_block_boundaries={HEAD: boundary},
        flag_policy_native_blocks={},
        binding_verdicts={},
        census_rows={},
        binding_memo=None,
        prefix_native_entries={},
        prefix_capture_requested=False,
        work_units=0,
        accounted_work_units=0,
        work_limit=10_000_000,
        deadline=time.monotonic() + 120,
        callsite_addr=None,
        raw_facts=set(),
        normalized_facts=set(),
        classified_facts=set(),
        materialized_facts=set(),
        failures=0,
        first_failure_site=None,
    )


def _bind(ctx: SimpleNamespace, artifact: IRFunctionArtifact, block: Any) -> object:
    """Run one whole-block binding inside the shared census traversal scope."""
    with segment_call_dependency_traversal_scope_8616():
        return owner._bind_path_block_before_transfer_8616(ctx, artifact, block, None)


def test_ambient_view_refuses_a_block_lifted_under_the_flag_policy() -> None:
    """Without a published replay the architectural twin never equals the retained rows."""
    project, function, boundary, architectural, suppressed = _lifted_views()
    del function.info["status_flag_lift_artifact_8616"]
    ctx = _census_ctx(project, boundary, architectural)
    result = _bind(ctx, IRFunctionArtifact(HEAD, (suppressed,)), suppressed)
    assert result is Real16InvocationFailure8616.NATIVE_EFFECT_UNPROVEN
    assert ctx.failures == len(suppressed.instrs)
    assert ctx.flag_policy_native_blocks == {HEAD: False}


def test_published_policy_view_binds_the_retained_block() -> None:
    """The census re-derives the twin under the published policy and switches to it."""
    project, _function, boundary, architectural, suppressed = _lifted_views()
    assert resolve_status_flag_lift_artifact_8616(project, HEAD).source is StatusFlagLiftArtifactSource8616.PUBLISHED
    ctx = _census_ctx(project, boundary, architectural)
    assert _bind(ctx, IRFunctionArtifact(HEAD, (suppressed,)), suppressed) is None
    rebound = ctx.native_blocks[HEAD][HEAD]
    assert owner._native_block_bound_8616(rebound, suppressed) is True
    assert owner._native_block_bound_8616(rebound, architectural) is False
    # One re-derivation serves the whole census; the public view is a private copy.
    assert ctx.flag_policy_native_blocks[HEAD] is not ctx.native_blocks[HEAD]


@pytest.mark.parametrize("mutation", ["inserted", "deleted"])
def test_published_policy_view_still_requires_exact_rows(mutation: str) -> None:
    """A tampered retained block equals neither view and keeps its refusal."""
    project, _function, boundary, architectural, suppressed = _lifted_views()
    if mutation == "inserted":
        tampered = replace(suppressed, instrs=(*suppressed.instrs, IRInstr("NOP", None, (), addr=HEAD)))
    else:
        tampered = replace(suppressed, instrs=suppressed.instrs[:-1])
    ctx = _census_ctx(project, boundary, architectural)
    result = _bind(ctx, IRFunctionArtifact(HEAD, (tampered,)), tampered)
    assert result is Real16InvocationFailure8616.NATIVE_EFFECT_UNPROVEN
    assert ctx.failures == len(tampered.instrs)
    assert ctx.native_blocks[HEAD][HEAD] is architectural


def test_published_replay_reinstates_only_the_published_policy() -> None:
    """The replay reproduces the suppressed lift, yields no policy under a session, republishes nothing."""
    from inertia.ir.status_flag_lift_context import published_status_flag_lift_replay_8616

    project, function, boundary, architectural, suppressed = _lifted_views()
    published = resolve_status_flag_lift_artifact_8616(project, HEAD)
    assert published.source is StatusFlagLiftArtifactSource8616.PUBLISHED
    candidate = published.artifact.candidates[0]
    stats_before = dict(function.info["status_flag_lift_stats_8616"])
    assert cfg_status_flag_dead_write_mask_8616(candidate.instruction_address, candidate.written) is None

    with published_status_flag_lift_replay_8616(project, HEAD) as replaying:
        assert replaying is True
        assert cfg_status_flag_dead_write_mask_8616(candidate.instruction_address, candidate.written) == candidate.dead_writes
        assert owner._native_block_bound_8616(_raw_blocks(project, boundary)[0], suppressed) is True
        with published_status_flag_lift_replay_8616(project, HEAD) as nested:
            assert nested is False

    assert cfg_status_flag_dead_write_mask_8616(candidate.instruction_address, candidate.written) is None
    assert owner._native_block_bound_8616(_raw_blocks(project, boundary)[0], architectural) is True
    assert function.info["status_flag_lift_stats_8616"] == stats_before
    assert resolve_status_flag_lift_artifact_8616(project, HEAD).artifact == published.artifact


def test_published_replay_yields_no_policy_without_published_evidence() -> None:
    """A function with no finalized session has no policy to reinstate; a live one is never nested."""
    from inertia.ir.status_flag_lift_context import published_status_flag_lift_replay_8616

    project, function = _project_function()
    boundary = exact_function_range_boundary_8616(project, HEAD, CALLER_END)
    assert resolve_status_flag_lift_artifact_8616(project, HEAD) is None
    with published_status_flag_lift_replay_8616(project, HEAD) as replaying:
        assert replaying is False
    with (
        active_status_flag_lift_context_8616(project, function) as session,
        published_status_flag_lift_replay_8616(project, HEAD) as under_session,
    ):
        assert under_session is False
        # The live session is the policy here: its own lift consumes its candidates.
        _raw_blocks(project, boundary)
        assert session.materialized_addresses == frozenset({HEAD})


@pytest.mark.parametrize("early", [False, True])
def test_cli_keeps_native_flag_view_through_final_validation(early: bool) -> None:
    """A final census must see the same CFG omissions as the initial lift."""
    from inertia.cli.cli_decompilation import _DecompileRun8616

    project, function = _project_function()
    boundary = exact_function_range_boundary_8616(project, HEAD, CALLER_END)
    assert boundary is not None
    full = _raw_blocks(project, boundary)[0]
    observed = []

    class Probe(_DecompileRun8616):
        def _run_phases_8616(self, phases):
            for phase in phases:
                if phase.__name__ == "phase_decompiler_run_8616":
                    with active_status_flag_lift_context_8616(project, function):
                        observed.append(_raw_blocks(project, boundary)[0])
                if phase.__name__ == "phase_render_refresh_8616":
                    observed.append(_raw_blocks(project, boundary)[0])
                    if early:
                        return "early"
            return None

        def phase_finish_8616(self):
            observed.append(_raw_blocks(project, boundary)[0])
            return "done"

    run = Probe(project, None, function, timeout=30, api_style="dos")
    assert run.run_8616() == ("early" if early else "done")
    assert len(observed) == (2 if early else 3)
    assert len(observed[0].instrs) < len(full.instrs)
    assert all(block.instrs == observed[0].instrs for block in observed)
    assert _raw_blocks(project, boundary)[0].instrs == full.instrs
