"""Scoped call-stack input authority through materialization and validation.

Declared-world controls: AX=0 nets 0, AX=4 nets -4. Every control binds the
real carrier/context/domains from the native fixture — never a fabricated
scope or a guessed scalar.

Wrapper-protocol scope: these are native-proof positives driving a
handwritten-C wrapper protocol fixture. The AX4 callee loops on a selector
path in the native CFG while the generated C runs sequentially, so these
tests control the emitted wrapper protocol — ordered temporaries, SP word
writes, binding markers — not native execution equivalence or
whole-function acceptance.
"""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
import time
from collections.abc import Iterator
from dataclasses import replace
from itertools import count
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import angr
import pytest
from angr.analyses.decompiler.structured_codegen import c
from angr.knowledge_plugins.functions.function import Function
from angr.sim_type import SimTypeFunction, SimTypeInt, SimTypeShort

import inertia.ir.entry_domain_call_preservation as call_owner
from inertia.alias.scoped_call_stack_context import (
    ScopedCallEntryBinding8616,
    ScopedCallStackContext8616,
    prove_scoped_call_stack_context_8616,
)
from inertia.frontend.x86_16.lift_86_16 import Lifter86_16  # noqa: F401
from inertia.ir.declared_entry_pipeline import (
    DeclaredEntryPipeline8616,
    prepare_declared_entry_pipeline_8616,
    retain_declared_entry_pipeline_8616,
)
from inertia.ir.function_artifact import IRFunctionArtifact
from inertia.ir.ir_boundary_cfg import IRBoundaryCoverageResult8616
from inertia.ir.real16_invocation_domain import Real16InvocationDomain8616
from inertia.ir.scoped_call_stack_coordinates import IRScopedCallStackCoordinates8616
from inertia.ir.ssa_function import build_x86_16_function_ssa
from inertia.lowering.call_stack_input_contracts import (
    CALL_STACK_INPUT_BINDING_TAG_8616,
)
from inertia.lowering.call_stack_input_replay import (
    run_call_stack_input_aware_lowering_8616,
)
from inertia.lowering.call_stack_inputs import lower_call_stack_inputs_8616
from inertia.lowering.entry_stack_pointer_capture import (
    EntryStackPointerCaptureFailure8616,
    ScopedCallPositionAuthority8616,
    observe_entry_stack_pointer_capture_8616,
    prepare_entry_stack_pointer_capture_8616,
)
from inertia.lowering.scoped_call_overlay import (
    ScopedCallRescueStatus8616,
    ScopedCallStackOverlay8616,
    effective_scoped_call_inputs_8616,
    rescue_scoped_call_overlay_8616,
    retain_scoped_call_overlay_8616,
    retained_scoped_call_overlay_8616,
    retained_scoped_call_rescue_attempt_8616,
)
from inertia.pipeline.call_stack_input_outcome import (
    CallStackInputFailure8616,
    CallStackInputStatus8616,
)
from inertia.pipeline.errors import PipelineHardError
from inertia.pipeline.structured_ast_output import (
    observe_structured_ast_output_8616,
)
from inertia.semantics.call_outputs import materialize_call_outputs_8616
from inertia.semantics.call_return_segment import ReturnSegmentFrame8616
from inertia.semantics.call_stack_effect_pipeline import CallSemanticProjection8616
from inertia.semantics.call_stack_effects import materialize_call_stack_effects_8616
from inertia.semantics.callsite_summary import CallsiteSummary8616
from inertia.semantics.scoped_call_stack_coordinates import (
    prove_scoped_call_stack_coordinates_8616,
)
from inertia.validation.validation_call_stack_inputs import (
    CallContextRefusal8616,
    CallStackInputValidation8616,
    ScopedCallStackInputValidation8616,
    validate_call_stack_inputs_8616,
    validate_scoped_call_stack_inputs_8616,
)
from tests.alias.test_call_stack_positions import _fixture as _universal_fixture
from tests.pipeline.test_structured_ast_output import _actual_ast
from tests.support.scoped_stack_fixture import (
    CALL2_RET_1,
    CALL2_RET_2,
    CALL2_SITE_1,
    CALL2_SITE_2,
    CALLEE,
    CALLEE_LOOP,
    CALLER,
    CALLSITE,
    RETURN_ADDR,
    build_scoped_stack_parts_8616,
    scoped_callee_domain_for_callsite_8616,
)

pytestmark = pytest.mark.decompiler

_RETURN_ADDRS = {CALLSITE: RETURN_ADDR, CALL2_SITE_1: CALL2_RET_1,
                 CALL2_SITE_2: CALL2_RET_2}

# ``_world``/``_lowered_world`` hand the full declared environment to each
# control: fixture parts, caller artifact, the angr-facing codegen namespace,
# the bound C calls, the authenticated context and the per-callsite domains.
type _ScopedWorld = tuple[
    dict[str, object], IRFunctionArtifact, SimpleNamespace, list[Any],
    ScopedCallStackContext8616, dict[int, tuple[object, object, object]],
]


def _carrier_for(
    parts: dict[str, object], artifact: IRFunctionArtifact,
    callsite: int, caller_scope: object, callee_scope: object,
    coverage: object,
) -> IRScopedCallStackCoordinates8616:
    """Build the scoped carrier bound to one exact callsite row."""
    call_instr = call_block = None
    for block in artifact.blocks:
        for instr in block.instrs:
            if instr.op == "CALL" and instr.addr == callsite:
                call_instr, call_block = instr, block
    assert call_instr is not None
    summary = CallsiteSummary8616(
        callsite_addr=callsite, target_addr=CALLEE,
        return_addr=_RETURN_ADDRS[callsite],
        kind="near", arg_count=0, arg_widths=(), stack_cleanup=None,
        return_register=None, return_used=None,
    )
    carrier = prove_scoped_call_stack_coordinates_8616(
        cast(angr.Project, parts["project"]), summary,
        instruction=call_instr, block=call_block,
        return_frame=ReturnSegmentFrame8616(callsite_addr=callsite),
        caller_scope=cast(Real16InvocationDomain8616, caller_scope),
        callee_scope=cast(Real16InvocationDomain8616, callee_scope),
        coverage=cast(IRBoundaryCoverageResult8616, coverage),
    )
    assert carrier.failure is None
    return carrier


def _domains(
    parts: dict[str, object], two_calls: bool,
) -> dict[int, tuple[object, object, object]]:
    """Pair each callsite with its own authenticated caller/callee domains."""
    if not two_calls:
        return {CALLSITE: (parts["caller_domain"], parts["callee_domain"],
                           parts["coverage"])}
    second = scoped_callee_domain_for_callsite_8616(parts, CALL2_SITE_2)
    return {
        CALL2_SITE_1: (parts["caller_domain"], parts["callee_domain"],
                       parts["coverage"]),
        CALL2_SITE_2: second,
    }


def _caller_codegen(project: angr.Project, address: int) -> SimpleNamespace:
    """Build the shared mutable C tree with its actual function address."""
    counter = count()
    codegen = SimpleNamespace(
        project=project, next_node_idx=lambda: next(counter),
        next_ident=lambda name: name, display_vvar_ids=False,
        cstyle_null_cmp=False, stmt_comments={}, expr_comments={},
        display_block_addrs=False, use_compound_assignments=False,
        prettify_thiscall=False, show_casts=True, const_formats={},
        max_str_len=2048, kb=project.kb,
        default_simtype_from_bits=lambda bits, signed=False: None,
    )
    root = c.CStatements([], codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        addr=address, statements=root, variables_in_use={},
        variable_manager=project.kb.variables[address], refresh=lambda: None)
    codegen._variables_in_use = codegen.cfunc.variables_in_use
    return codegen


def _world(ax_seed: int, *, two_calls: bool = False) -> _ScopedWorld:
    """Declared world with context, codegen and bound C calls."""
    parts = build_scoped_stack_parts_8616(ax_seed, CALLEE_LOOP, two_calls=two_calls)
    artifact = parts["caller_artifact"]
    assert isinstance(artifact, IRFunctionArtifact)
    domains = _domains(parts, two_calls)
    bindings = tuple(
        ScopedCallEntryBinding8616(
            _carrier_for(parts, artifact, site, *triple),
            cast(Real16InvocationDomain8616, triple[0]),
            cast(Real16InvocationDomain8616, triple[1]),
        )
        for site, triple in domains.items()
    )
    context = prove_scoped_call_stack_context_8616(bindings)
    assert context is not None
    project = cast(angr.Project, parts["project"])
    codegen = _caller_codegen(project, CALLER)
    codegen._func = None
    root = codegen.cfunc.statements
    codegen._inertia_vex_ir_artifact = artifact
    calls: list[Any] = []
    for site in domains:
        target = Function(project.kb.functions, CALLEE, name="callee")
        target.prototype = SimTypeFunction([], SimTypeShort(False)).with_arch(
            project.arch)
        calls.append(c.CFunctionCall(
            "callee", target, [], tags={"ins_addr": site}, codegen=codegen))
    if len(calls) == 1:
        root.statements = [c.CReturn(c.CBinaryOp(
            "Add", calls[0], c.CConstant(1, SimTypeInt(False), codegen=codegen),
            codegen=codegen), codegen=codegen)]
    else:
        root.statements = [
            c.CExpressionStatement(calls[0], codegen=codegen),
            c.CReturn(c.CBinaryOp(
                "Add", calls[1],
                c.CConstant(1, SimTypeInt(False), codegen=codegen),
                codegen=codegen), codegen=codegen)]
    return parts, artifact, codegen, calls, context, domains


def _wrappers(codegen: SimpleNamespace) -> list[Any]:
    """Collect every materialized binding wrapper in the actual tree."""
    from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
    return [
        node for node in _iter_c_nodes_deep_8616(codegen.cfunc.statements)
        if isinstance(node, c.CMultiStatementExpression)
        and CALL_STACK_INPUT_BINDING_TAG_8616 in node.tags
    ]


def _compile_and_run(codegen: SimpleNamespace, path: Path, entry: int) -> tuple[int, ...]:
    """Compile the generated caller against an SP-observing callee."""
    declarations = '\n'.join(
        f'{value.type.c_repr()} {value.c_repr()};'
        for value in codegen.cfunc.variables_in_use.values())
    text = f'''#include <stdint.h>
#include <stdio.h>
uint32_t inertia_esp={entry};
unsigned calls=0;
unsigned short callee(void) {{ ++calls; return inertia_esp & 0xffff; }}
unsigned short caller(void) {{ {declarations}
{codegen.cfunc.statements.c_repr()}
}}
int main(void) {{ unsigned value=caller();
printf("%u %u %u %u\\n",value,calls,inertia_esp & 0xffff,inertia_esp >> 16); }}
'''
    path.write_text(text)
    compiler = shutil.which('gcc')
    assert compiler is not None
    compiled = subprocess.run(
        [compiler, '-std=c11', str(path), '-o', str(path.with_suffix(''))],
        capture_output=True, text=True)
    assert compiled.returncode == 0, compiled.stderr + text
    executed = subprocess.run(
        [str(path.with_suffix(''))], capture_output=True, text=True, check=True)
    return tuple(map(int, executed.stdout.split()))


def test_scoped_ax0_materializes_validates_and_executes(tmp_path: Path) -> None:
    """AX=0: net-zero caller delta lowers, validates and executes faithfully."""
    parts, _art, codegen, _calls, context, _d = _world(0)
    entry = 0x12348000
    result = lower_call_stack_inputs_8616(
        codegen, scoped_context=context,
        scoped_caller_scope=cast(Real16InvocationDomain8616,
                                 parts["caller_domain"]))
    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements, scoped_context=context,
        scoped_caller_scope=cast(Real16InvocationDomain8616,
                                 parts["caller_domain"]))
    assert verdict.complete and not verdict.issue_tokens()
    assert _compile_and_run(codegen, tmp_path / 'ax0.c', entry) == (
        (entry - 1) & 0xffff, 1, entry & 0xffff, entry >> 16)


def test_scoped_ax4_net_minus_four(tmp_path: Path) -> None:
    """AX=4: the conditional -4 delta reaches the generated word writes."""
    parts, _art, codegen, _calls, context, _d = _world(4)
    entry = 0x8000
    result = lower_call_stack_inputs_8616(
        codegen, scoped_context=context,
        scoped_caller_scope=cast(Real16InvocationDomain8616,
                                 parts["caller_domain"]))
    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    assert _compile_and_run(codegen, tmp_path / 'ax4.c', entry) == (
        (entry - 1) & 0xffff, 1, (entry - 4) & 0xffff, entry >> 16)


def test_missing_context_refuses_atomically() -> None:
    """Scoped evidence stays unavailable without its offered context."""
    parts, _art, codegen, calls, context, _d = _world(0)
    original = codegen.cfunc.statements
    kwarg_sets: tuple[dict[str, Any], ...] = (
        {}, {"scoped_context": context},
        {"scoped_caller_scope": parts["caller_domain"]})
    for kwargs in kwarg_sets:
        result = lower_call_stack_inputs_8616(codegen, **kwargs)
        assert result is not None
        assert result.failure is CallStackInputFailure8616.POSITION_UNPROVEN
        assert codegen.cfunc.statements is original and calls[0].args == []
        assert not codegen.cfunc.variables_in_use


def test_foreign_context_and_scope_refuse() -> None:
    """Another world's context or caller domain supplies no authority."""
    parts, _art, codegen, calls, context, _d = _world(0)
    parts_b, _art_b, _cg_b, _calls_b, context_b, _d_b = _world(0)
    original = codegen.cfunc.statements
    kwarg_sets: tuple[dict[str, Any], ...] = (
        {"scoped_context": context_b,
         "scoped_caller_scope": parts["caller_domain"]},
        {"scoped_context": context,
         "scoped_caller_scope": parts_b["caller_domain"]},
    )
    for kwargs in kwarg_sets:
        result = lower_call_stack_inputs_8616(codegen, **kwargs)
        assert result is not None and result.failure is not None
        assert codegen.cfunc.statements is original and calls[0].args == []


@pytest.mark.parametrize("two_calls", [False, True])
def test_byte_drift_revokes_materialized_authority(two_calls: bool) -> None:
    """Source mutation revokes validation and any further lowering."""
    parts, _art, codegen, _calls, context, _d = _world(0, two_calls=two_calls)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    lower_call_stack_inputs_8616(
        codegen, scoped_context=context, scoped_caller_scope=caller_scope)
    project = cast(angr.Project, parts["project"])
    project.loader.memory.store(0x1076, b"\x2b\xd9")
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert not verdict.complete and verdict.issue_tokens()
    result = lower_call_stack_inputs_8616(
        codegen, scoped_context=context, scoped_caller_scope=caller_scope)
    assert result is not None and result.failure is not None


def test_universal_validation_rejects_scoped_tree() -> None:
    """A scoped-only proof is never an unconditional validation success."""
    parts, _art, codegen, _calls, context, _d = _world(0)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    lower_call_stack_inputs_8616(
        codegen, scoped_context=context, scoped_caller_scope=caller_scope)
    universal = validate_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements)
    assert universal.issues and universal.materialized_count == 0
    scoped = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert scoped.complete
    assert isinstance(scoped, ScopedCallStackInputValidation8616)
    assert not isinstance(scoped, CallStackInputValidation8616)


def test_forged_authority_refuses() -> None:
    """A marker carrying another world's retained result cannot verify."""
    parts, _art, codegen, _calls, context, _d = _world(0)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    lower_call_stack_inputs_8616(
        codegen, scoped_context=context, scoped_caller_scope=caller_scope)
    parts_b, _art_b, _cg_b, _calls_b, _ctx_b, _d_b = _world(0)
    wrapper = _wrappers(codegen)[0]
    marker = wrapper.tags[CALL_STACK_INPUT_BINDING_TAG_8616]
    from inertia.alias.scoped_call_stack_positions import (
        prove_scoped_call_stack_position_8616,
    )
    block_addr, index = next(
        (block.addr, i) for block in _art_b.blocks
        for i, ins in enumerate(block.instrs) if ins.op == "CALL")
    forged = prove_scoped_call_stack_position_8616(
        _art_b, block_addr, index,
        cast(Real16InvocationDomain8616, parts_b["caller_domain"]),
        cast(Real16InvocationDomain8616, parts_b["callee_domain"]),
        context=_ctx_b)
    assert forged.failure is None
    wrapper.tags[CALL_STACK_INPUT_BINDING_TAG_8616] = replace(
        marker, authority=ScopedCallPositionAuthority8616(forged))
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert not verdict.complete


def test_two_calls_each_materialize_under_own_binding(tmp_path: Path) -> None:
    """Two callsites use their individually authenticated domains."""
    parts, _art, codegen, _calls, context, _d = _world(4, two_calls=True)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    result = lower_call_stack_inputs_8616(
        codegen, scoped_context=context, scoped_caller_scope=caller_scope)
    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    assert len(_wrappers(codegen)) == 2
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert verdict.complete
    entry = 0x12340000
    value, call_count, low, high = _compile_and_run(
        codegen, tmp_path / 'two.c', entry)
    assert (value, call_count, low, high) == (
        (entry - 1) & 0xffff, 2, (entry - 4) & 0xffff, entry >> 16)


def test_scoped_replay_and_context_free_replay() -> None:
    """Scoped contexts reopen under authority; without it replay refuses."""
    parts, _art, codegen, _calls, context, _d = _world(0)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    lower_call_stack_inputs_8616(
        codegen, scoped_context=context, scoped_caller_scope=caller_scope)
    consumed = []

    def consume() -> bool:
        consumed.append(True)
        return False

    assert not run_call_stack_input_aware_lowering_8616(
        codegen, consume, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert consumed == [True]
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert verdict.complete
    try:
        run_call_stack_input_aware_lowering_8616(
            codegen, consume)
        raised = False
    except PipelineHardError:
        raised = True
    assert raised and consumed == [True]


def _lowered_world(ax_seed: int = 0, *, two_calls: bool = False) -> _ScopedWorld:
    """A ``_world`` plus applied scoped lowering and complete validation.

    Native-proof positives driving a wrapper-protocol control — the AX4
    callee loops in the native CFG while the generated C runs sequentially —
    so they control the emitted protocol contract, not native execution
    equivalence.
    """
    parts, artifact, codegen, calls, context, domains = _world(
        ax_seed, two_calls=two_calls)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    result = lower_call_stack_inputs_8616(
        codegen, scoped_context=context, scoped_caller_scope=caller_scope)
    assert result is not None
    assert result.status is CallStackInputStatus8616.MATERIALIZED
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert verdict.complete
    return parts, artifact, codegen, calls, context, domains


def _find_projection(node: object, key: str) -> Iterator[object]:
    """Yield every value stored under an exact key in decoded JSON."""
    if isinstance(node, dict):
        for name, value in node.items():
            if name == key:
                yield value
            yield from _find_projection(value, key)
    elif isinstance(node, list):
        for item in node:
            yield from _find_projection(item, key)


def test_position_projection_cannot_diverge_from_retained_proof() -> None:
    """The scalar projection mirrors the retained proof and can never be set."""
    parts, artifact, codegen, _calls, context, _d = _lowered_world(4)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    root = codegen.cfunc.statements
    variables = dict(codegen.cfunc.variables_in_use)
    authority = _wrappers(codegen)[0].tags[
        CALL_STACK_INPUT_BINDING_TAG_8616].authority
    assert type(authority) is ScopedCallPositionAuthority8616
    assert authority.position is authority.result.proof
    assert authority.position is not None
    forged_result = replace(
        authority.result,
        proof=replace(
            authority.position,
            caller_after_offset=authority.position.caller_after_offset + 2))
    # The control deliberately writes through the read-only property
    # boundary; the dynamic Any surface keeps the attempted assignment so
    # the contract's AttributeError refusal stays the checked behavior.
    with pytest.raises(AttributeError):
        cast(Any, authority).position = forged_result.proof
    with pytest.raises(AttributeError):
        cast(Any, authority).result = forged_result
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, root, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert verdict.complete
    forged = ScopedCallPositionAuthority8616(forged_result)
    outcome = prepare_entry_stack_pointer_capture_8616(
        codegen, artifact, (forged,), scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert outcome is not None
    assert outcome.failure is EntryStackPointerCaptureFailure8616.SOURCE_CHANGED
    assert codegen.cfunc.statements is root
    assert dict(codegen.cfunc.variables_in_use) == variables


def test_validator_requires_offered_binding_set() -> None:
    """Every retained scoped use must bind under the OFFERED context."""
    parts, _art, codegen, calls, context, _d = _lowered_world(
        0, two_calls=True)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    root = codegen.cfunc.statements
    variables = dict(codegen.cfunc.variables_in_use)
    original_args = [tuple(call.args or []) for call in calls]
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, root, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert verdict.complete

    parts_b, _art_b, _cg_b, _calls_b, foreign_context, _d_b = _world(0)
    swapped = replace(context, bindings=(
        replace(context.bindings[0],
                callee_scope=cast(Real16InvocationDomain8616,
                                  parts_b["callee_domain"])),
        *context.bindings[1:]))
    for bad_context in (
            ScopedCallStackContext8616(),
            ScopedCallStackContext8616(context.bindings[:1]),
            foreign_context,
            swapped):
        verdict = validate_scoped_call_stack_inputs_8616(
            codegen, root, scoped_context=bad_context,
            scoped_caller_scope=caller_scope)
        assert not verdict.complete and verdict.issue_tokens()
        assert codegen.cfunc.statements is root
        assert [tuple(call.args or []) for call in calls] == original_args
        assert dict(codegen.cfunc.variables_in_use) == variables
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, root, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert verdict.complete


def test_capture_and_replay_require_offered_context() -> None:
    """Observation and replay authenticate the offered context itself."""
    parts, artifact, codegen, _calls, context, _d = _lowered_world(0)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    original = codegen.cfunc.statements
    assert observe_entry_stack_pointer_capture_8616(
        codegen, artifact, scoped_context=context,
        scoped_caller_scope=caller_scope) is not None
    for bad_context in (ScopedCallStackContext8616(), None):
        assert observe_entry_stack_pointer_capture_8616(
            codegen, artifact, scoped_context=bad_context,
            scoped_caller_scope=caller_scope) is None
    consumed = []

    def consume() -> bool:
        consumed.append(True)
        return False

    with pytest.raises(PipelineHardError):
        run_call_stack_input_aware_lowering_8616(
            codegen, consume, scoped_context=ScopedCallStackContext8616(),
            scoped_caller_scope=caller_scope)
    assert consumed == [] and codegen.cfunc.statements is original
    assert not run_call_stack_input_aware_lowering_8616(
        codegen, consume, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert consumed == [True]
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert verdict.complete


def test_authority_identity_includes_source_and_context() -> None:
    """Equality/hash include artifact and context identity, not just offsets."""
    parts, artifact, codegen, _calls, context, _d = _lowered_world(0)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    original_root = codegen.cfunc.statements
    variables = dict(codegen.cfunc.variables_in_use)
    original = _wrappers(codegen)[0].tags[
        CALL_STACK_INPUT_BINDING_TAG_8616].authority
    _parts_b, artifact_b, _cg_b, _calls_b, context_b, _d_b = _world(0)
    same = ScopedCallPositionAuthority8616(original.result)
    assert same == original and hash(same) == hash(original)
    variants = (
        ScopedCallPositionAuthority8616(
            replace(original.result, artifact=artifact_b)),
        ScopedCallPositionAuthority8616(
            replace(original.result, context=context_b)),
    )
    for variant in variants:
        assert variant.position == original.position
        assert variant.result.caller_scope is original.result.caller_scope
        assert variant != original
    assert len({original, same, *variants}) == 3
    for forged in variants:
        outcome = prepare_entry_stack_pointer_capture_8616(
            codegen, artifact, (forged,), scoped_context=context,
            scoped_caller_scope=caller_scope)
        assert outcome is not None
        assert outcome.failure is EntryStackPointerCaptureFailure8616.SOURCE_CHANGED
        assert codegen.cfunc.statements is original_root
        assert dict(codegen.cfunc.variables_in_use) == variables


def test_ast_copy_preserves_scoped_authority(tmp_path: Path) -> None:
    """Ordinary AST copies retain the live authority handle, not a projection."""
    parts, _art, codegen, calls, context, _d = _lowered_world(0)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    original_root = codegen.cfunc.statements
    original_marker = _wrappers(codegen)[0].tags[
        CALL_STACK_INPUT_BINDING_TAG_8616]
    memo = {id(codegen): codegen}
    memo.update({id(call.callee_func): call.callee_func for call in calls})
    copied_root = copy.deepcopy(original_root, memo)
    assert copied_root is not original_root
    codegen.cfunc.statements = copied_root
    copied_marker = _wrappers(codegen)[0].tags[
        CALL_STACK_INPUT_BINDING_TAG_8616]
    assert copied_marker.authority is original_marker.authority
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert verdict.complete
    universal = validate_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements)
    assert universal.issues
    entry = 0x12348000
    assert _compile_and_run(codegen, tmp_path / 'copy.c', entry) == (
        (entry - 1) & 0xffff, 1, entry & 0xffff, entry >> 16)
    project = cast(angr.Project, parts["project"])
    project.loader.memory.store(0x1076, b"\x2b\xd9")
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert not verdict.complete


def test_scoped_snapshot_is_diagnostic_not_restored_authority() -> None:
    """Snapshots publish a scoped diagnostic that cannot re-enter as authority."""
    parts, _art, codegen, _calls, context, _d = _lowered_world(0)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    wrapper = _wrappers(codegen)[0]
    marker = wrapper.tags[CALL_STACK_INPUT_BINDING_TAG_8616]
    generator, constant = _actual_ast()
    constant.tags["binding"] = marker
    observed = observe_structured_ast_output_8616(generator)
    assert observed.complete and observed.snapshot is not None
    payload = json.loads(observed.snapshot.payload_json)
    bindings = list(_find_projection(payload, "call_stack_input_binding"))
    assert bindings
    diagnostics = [
        value for binding in bindings
        for value in _find_projection(binding, "scoped_call_position")]
    assert diagnostics
    assert isinstance(diagnostics[0], dict)
    scopes = {
        item[0]: item[1] for item in diagnostics[0].get("mapping", [])
        if isinstance(item, list) and len(item) == 2
    }
    assert scopes.get("position") is not None
    assert scopes.get("caller_scope") is not None
    assert scopes.get("callee_scope") is not None
    wrapper.tags[CALL_STACK_INPUT_BINDING_TAG_8616] = bindings[0]
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert not verdict.complete
    wrapper.tags[CALL_STACK_INPUT_BINDING_TAG_8616] = marker
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements, scoped_context=context,
        scoped_caller_scope=caller_scope)
    assert verdict.complete


def _near_summary(callsite: int, return_addr: int) -> CallsiteSummary8616:
    """Describe the fixture's one near call to the declared callee."""
    return CallsiteSummary8616(
        callsite_addr=callsite, target_addr=CALLEE, return_addr=return_addr,
        kind="near", arg_count=0, arg_widths=(), stack_cleanup=None,
        return_register=None, return_used=None,
    )


def _codegen_for(
    project: angr.Project, function_addr: int, callsites: tuple[int, ...],
    callee_addr: int = CALLEE,
) -> SimpleNamespace:
    """Angr-facing codegen namespace with one bound structured call per callsite."""
    counter = count()
    codegen = SimpleNamespace(
        project=project, next_node_idx=lambda: next(counter),
        next_ident=lambda name: name, display_vvar_ids=False,
        cstyle_null_cmp=False, stmt_comments={}, expr_comments={},
        display_block_addrs=False, use_compound_assignments=False,
        prettify_thiscall=False, show_casts=True, const_formats={},
        max_str_len=2048, kb=project.kb, _func=None,
        default_simtype_from_bits=lambda bits, signed=False: None,
    )
    root = c.CStatements([], codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        addr=function_addr, statements=root, variables_in_use={},
        variable_manager=project.kb.variables[function_addr], refresh=lambda: None)
    codegen._variables_in_use = codegen.cfunc.variables_in_use
    calls: list[Any] = []
    for site in callsites:
        target = Function(project.kb.functions, callee_addr, name="callee")
        target.prototype = SimTypeFunction([], SimTypeShort(False)).with_arch(
            project.arch)
        calls.append(c.CFunctionCall(
            "callee", target, [], tags={"ins_addr": site}, codegen=codegen))
    if len(calls) == 1:
        root.statements = [c.CReturn(c.CBinaryOp(
            "Add", calls[0], c.CConstant(1, SimTypeInt(False), codegen=codegen),
            codegen=codegen), codegen=codegen)]
    else:
        root.statements = [
            c.CExpressionStatement(calls[0], codegen=codegen),
            c.CReturn(c.CBinaryOp(
                "Add", calls[1], c.CConstant(1, SimTypeInt(False), codegen=codegen),
                codegen=codegen), codegen=codegen)]
    return codegen


def _declared_lane_codegen(
    ax_seed: int, callsites: tuple[int, ...] = (CALLSITE,),
) -> tuple[SimpleNamespace, CallSemanticProjection8616]:
    """Caller codegen carrying a real proven declared entry and its projection as source.

    The fixture installs its invocation source only while it builds; the
    entry pipeline needs it installed, so it is reinstalled for exactly that
    preparation. The solved source is then the real call-Semantics projection
    of the pipeline's raw artifact — the same shape the decompiler exposes.
    """
    parts = build_scoped_stack_parts_8616(ax_seed, CALLEE_LOOP, two_calls=len(callsites) == 2)
    project = cast(angr.Project, parts["project"])
    codegen = _codegen_for(project, CALLER, callsites)
    call_owner.install_real16_invocation_source_8616(
        project, call_owner.Real16InvocationSource8616(
            boot=parts["boot"], boot_recompute=parts["recompute"],
            callsite_index=parts["index"], function_entries=(parts["admission"],)))
    try:
        entry = prepare_declared_entry_pipeline_8616(project, codegen, CALLER)
        assert isinstance(entry, DeclaredEntryPipeline8616)
    finally:
        call_owner.install_real16_invocation_source_8616(project, None)
    retain_declared_entry_pipeline_8616(codegen, entry)
    raw = entry.bundle.artifact
    effects = materialize_call_stack_effects_8616(raw, {}, project=project)
    outputs = materialize_call_outputs_8616(effects.function, {})
    ssa = build_x86_16_function_ssa(outputs.function)
    projection = CallSemanticProjection8616(raw, effects, outputs, ssa)
    returns = {CALLSITE: RETURN_ADDR, CALL2_SITE_1: CALL2_RET_1, CALL2_SITE_2: CALL2_RET_2}
    codegen._inertia_callsite_summary_inventory_8616 = {
        site: _near_summary(site, returns[site]) for site in callsites}
    codegen._inertia_vex_ir_artifact = projection.outputs.function
    codegen._inertia_vex_ir_function_ssa = ssa
    codegen._inertia_call_semantic_projection_8616 = projection
    return codegen, projection


def test_declared_caller_rescues_through_its_retained_records(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Universal first: the refused caller is rescued, retained and revalidated in scope."""
    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, projection = _declared_lane_codegen(4)
    solved = projection.outputs.function
    assert retained_scoped_call_overlay_8616(codegen) is None

    result = lower_call_stack_inputs_8616(codegen)

    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    overlay = retained_scoped_call_overlay_8616(codegen, solved)
    assert overlay is not None and overlay.bound_callsites == (CALLSITE,)
    assert overlay.context.universal_transfers
    assert overlay.context.chain_artifact is projection.source_ir
    assert overlay.context.chain_projection is projection
    verdict = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
    assert not verdict.issue_tokens() and verdict.materialized_count == 1
    assert verdict.scope_restricted
    assert verdict.scope is not None
    assert verdict.scope.context is overlay.context
    assert verdict.scope.bound_callsites == (CALLSITE,)
    assert verdict.scope.transfer_callsites == ()
    # The rescued caller keeps the AX=4 net -4 transfer through materialization.
    assert _compile_and_run(codegen, tmp_path / 'rescued.c', 0x8000) == (
        (0x8000 - 1) & 0xffff, 1, (0x8000 - 4) & 0xffff, 0x8000 >> 16)
    # The overlay names the artifact it was built for; another source reuses nothing.
    assert retained_scoped_call_overlay_8616(codegen, replace(solved)) is None


def test_gate_without_a_declared_entry_keeps_the_universal_refusal() -> None:
    """No proven declared entry on the codegen: nothing is rescued or retained."""
    _parts, artifact, codegen, calls, _context, _d = _world(0)
    original = codegen.cfunc.statements

    assert rescue_scoped_call_overlay_8616(codegen, artifact, budget=60.0) is None
    result = lower_call_stack_inputs_8616(codegen)

    assert result is not None
    assert result.failure is CallStackInputFailure8616.POSITION_UNPROVEN
    assert retained_scoped_call_overlay_8616(codegen) is None
    assert codegen.cfunc.statements is original and calls[0].args == []


def test_rescued_overlay_refuses_a_derivation_without_its_projection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A solved artifact derived from the chain-bound one needs the projection naming both."""
    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, projection = _declared_lane_codegen(4)
    solved = projection.outputs.function
    codegen._inertia_call_semantic_projection_8616 = None

    assert rescue_scoped_call_overlay_8616(codegen, solved, budget=60.0) is None
    result = lower_call_stack_inputs_8616(codegen)

    assert result is not None
    assert result.failure is CallStackInputFailure8616.POSITION_UNPROVEN
    assert retained_scoped_call_overlay_8616(codegen) is None


def test_policy_never_admits_a_call_without_any_transfer() -> None:
    """One binding among two scoped-only calls leaves the other refused, tree untouched."""
    parts, _artifact, codegen, calls, context, _d = _world(4, two_calls=True)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    original = codegen.cfunc.statements
    partial = ScopedCallStackContext8616(context.bindings[:1], universal_transfers=True)

    result = lower_call_stack_inputs_8616(
        codegen, scoped_context=partial, scoped_caller_scope=caller_scope)

    assert result is not None
    assert result.failure is CallStackInputFailure8616.POSITION_UNPROVEN
    assert codegen.cfunc.statements is original
    assert [tuple(call.args or []) for call in calls] == [(), ()]
    # Both bindings together still lower the same tree.
    complete = lower_call_stack_inputs_8616(
        codegen, scoped_context=context, scoped_caller_scope=caller_scope)
    assert complete is not None
    assert complete.status is CallStackInputStatus8616.MATERIALIZED


def test_universal_transfer_call_materializes_as_scope_restricted(tmp_path: Path) -> None:
    """A call with a proven universal transfer lowers and validates on the retained solve."""
    parts, _artifact, _scoped_codegen, _calls, _context, _d = _world(0)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    project, solved, _block, _index = _universal_fixture(
        "e80500 83c001 c3 90 89e0 c3", 0x1000)
    # ``e8 05 00`` at 0x1000 returns into 0x1003, so the callee is ``mov ax,sp; ret`` at 0x1008.
    codegen = _codegen_for(
        cast(angr.Project, project), 0x1000, (0x1000,), callee_addr=0x1008)
    codegen._inertia_vex_ir_artifact = solved
    retain_scoped_call_overlay_8616(codegen, ScopedCallStackOverlay8616(
        ScopedCallStackContext8616((), universal_transfers=True), caller_scope, solved))

    result = lower_call_stack_inputs_8616(codegen)

    assert result is not None and result.status is CallStackInputStatus8616.MATERIALIZED
    verdict = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
    assert not verdict.issue_tokens() and verdict.materialized_count == 1
    assert verdict.scope_restricted
    assert verdict.scope is not None
    assert verdict.scope.bound_callsites == ()
    assert verdict.scope.transfer_callsites == (0x1000,)
    # The explicit scoped API binds nothing here and refuses the same tree.
    explicit = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements,
        scoped_context=ScopedCallStackContext8616(), scoped_caller_scope=caller_scope)
    assert not explicit.complete and explicit.issue_tokens()


def test_rescue_is_off_without_a_configured_budget() -> None:
    """No budget configured: even a rescued-shaped caller keeps its universal refusal."""
    codegen, _projection = _declared_lane_codegen(4)
    original = codegen.cfunc.statements

    result = lower_call_stack_inputs_8616(codegen)

    assert result is not None
    assert result.failure is CallStackInputFailure8616.POSITION_UNPROVEN
    assert retained_scoped_call_overlay_8616(codegen) is None
    assert retained_scoped_call_rescue_attempt_8616(
        codegen, cast(IRFunctionArtifact, codegen._inertia_vex_ir_artifact)) is None
    assert codegen.cfunc.statements is original


def test_malformed_rescue_budget_is_an_operator_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """A budget that is not a number is raised, never read as off or as unlimited."""
    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "soon")
    codegen, _projection = _declared_lane_codegen(4)

    with pytest.raises(ValueError, match="INERTIA_SCOPED_CALL_RESCUE_BUDGET"):
        lower_call_stack_inputs_8616(codegen)


def test_refused_rescue_is_attempted_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rescue that refused is retained as refused; the next lowering does not retry it."""
    import inertia.lowering.scoped_call_overlay as overlay_module
    from inertia.ir.scoped_call_stack_coordinates import (
        ScopedCallStackCoordinateFailure8616,
    )

    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _projection = _declared_lane_codegen(4)
    solved = cast(IRFunctionArtifact, codegen._inertia_vex_ir_artifact)
    prove = overlay_module.prove_scoped_call_stack_coordinates_8616
    attempts: list[int] = []

    def refusing_carrier(*args: Any, **kwargs: Any) -> Any:
        attempts.append(1)
        return replace(
            prove(*args, **kwargs),
            failure=ScopedCallStackCoordinateFailure8616.EFFECT_REFUSED)

    monkeypatch.setattr(
        overlay_module, "prove_scoped_call_stack_coordinates_8616", refusing_carrier)
    for _ in range(2):
        result = lower_call_stack_inputs_8616(codegen)
        assert result is not None
        assert result.failure is CallStackInputFailure8616.POSITION_UNPROVEN

    attempt = retained_scoped_call_rescue_attempt_8616(codegen, solved)
    assert attempt is not None
    assert attempt.status is ScopedCallRescueStatus8616.REFUSED
    assert attempts == [1]
    assert retained_scoped_call_overlay_8616(codegen) is None


def test_expired_overlay_resolves_to_nothing() -> None:
    """An overlay past its budget is not retained evidence for any consumer."""
    parts, artifact, codegen, _calls, context, _d = _world(0)
    caller_scope = cast(Real16InvocationDomain8616, parts["caller_domain"])
    expired = prove_scoped_call_stack_context_8616(
        context.bindings, deadline=time.monotonic() - 1.0)
    assert expired is not None and expired.expired_8616

    retain_scoped_call_overlay_8616(
        codegen, ScopedCallStackOverlay8616(expired, caller_scope, artifact))

    assert retained_scoped_call_overlay_8616(codegen, artifact) is None
    assert effective_scoped_call_inputs_8616(codegen, artifact, None, None) == (None, None)
    result = lower_call_stack_inputs_8616(codegen)
    assert result is not None
    assert result.failure is CallStackInputFailure8616.POSITION_UNPROVEN


def _regenerate_declared_lane_source(codegen: SimpleNamespace) -> None:
    """Re-derive the caller's solved source and projection under the same codegen and tree.

    The structuring stage runs the call-stack-effect pipeline again and attaches
    its new output as the codegen's source. The regenerated artifact is another
    object of the same function; the tree and its call contexts stay.
    """
    raw = cast(CallSemanticProjection8616, codegen._inertia_call_semantic_projection_8616).source_ir
    effects = materialize_call_stack_effects_8616(raw, {}, project=codegen.project)
    outputs = materialize_call_outputs_8616(effects.function, {})
    ssa = build_x86_16_function_ssa(outputs.function)
    projection = CallSemanticProjection8616(raw, effects, outputs, ssa)
    codegen._inertia_vex_ir_artifact = projection.outputs.function
    codegen._inertia_vex_ir_function_ssa = ssa
    codegen._inertia_call_semantic_projection_8616 = projection




def test_contexts_that_are_not_this_owners_publications_stay_refused_after_a_regeneration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The control: call contexts without a recorded publication are never unwrapped.

    The same regeneration after the same rescue, with the publication record gone:
    the later consumer is refused before it runs and the contexts stay as they are.
    """
    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _projection = _declared_lane_codegen(4)
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
    _regenerate_declared_lane_source(codegen)
    del codegen._inertia_call_context_publications_8616
    wrappers = _wrappers(codegen)
    assert len(wrappers) == 1
    consumed: list[bool] = []

    def consume() -> bool:
        """The consumer that must not run."""
        consumed.append(True)
        return False

    with pytest.raises(PipelineHardError):
        run_call_stack_input_aware_lowering_8616(codegen, consume)

    assert consumed == []
    assert _wrappers(codegen) == wrappers


def test_validator_authenticates_each_shared_authority_once_per_walk(monkeypatch: pytest.MonkeyPatch) -> None:
    """Both wrappers share their exact proof objects with the observed capture, never with a later walk."""
    parts, _artifact, codegen, _calls, context, _domains = _lowered_world(0, two_calls=True)
    caller = parts["caller_domain"]
    checked = []
    from inertia.alias.scoped_call_stack_positions import ScopedCallStackPositionResult8616

    expected = {id(wrapper.tags[CALL_STACK_INPUT_BINDING_TAG_8616].authority.result)
                for wrapper in _wrappers(codegen)}
    original = ScopedCallStackPositionResult8616._accepts_scopes

    def observe(self, *args, **kwargs):
        checked.append(id(self))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(ScopedCallStackPositionResult8616, "_accepts_scopes", observe)
    for _ in range(2):
        checked.clear()
        verdict = validate_scoped_call_stack_inputs_8616(
            codegen, codegen.cfunc.statements, scoped_context=context, scoped_caller_scope=caller)
        assert verdict.complete and verdict.materialized_count == 2
        assert len(checked) == 2
        assert set(checked) == expected


@pytest.mark.parametrize("lowering", [False, True])
def test_validator_refuses_when_authority_expires_between_capture_and_wrapper(
    monkeypatch: pytest.MonkeyPatch, lowering: bool,
) -> None:
    """Identity with a verified capture never extends the underlying proof deadline."""
    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _ = _declared_lane_codegen(4)
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
    overlay = retained_scoped_call_overlay_8616(codegen)
    assert overlay is not None
    clock = time.monotonic
    original = ScopedCallPositionAuthority8616.is_current_for

    def expire_after_check(self, *args, **kwargs):
        valid = original(self, *args, **kwargs)
        monkeypatch.setattr(time, "monotonic", lambda: clock() + 61)
        return valid

    monkeypatch.setattr(ScopedCallPositionAuthority8616, "is_current_for", expire_after_check)
    if lowering:
        result = lower_call_stack_inputs_8616(codegen)
        assert overlay.context.expired_8616
        assert result.status is CallStackInputStatus8616.REFUSED and not result.stats.materialized_count
        return
    verdict = validate_scoped_call_stack_inputs_8616(
        codegen, codegen.cfunc.statements, scoped_context=overlay.context,
        scoped_caller_scope=overlay.caller_scope)
    assert overlay.context.expired_8616
    assert not verdict.complete and verdict.materialized_count == 0
    assert [(issue.reason, issue.marker_site) for issue in verdict.issues if issue.reason is not None] == [
        (CallContextRefusal8616.CAPTURE_UNAVAILABLE, 0x1023),
    ]


def test_lowering_reuses_only_current_capture(monkeypatch: pytest.MonkeyPatch) -> None:
    """A stable replay needs one map for all checked positions, fresh on each walk."""
    parts, artifact, codegen, _, context, _ = _lowered_world(4, two_calls=True)
    original = ScopedCallStackContext8616.call_deltas_for
    checks = []

    def project(self, caller, source):
        checks.append((self, source))
        return original(self, caller, source)

    monkeypatch.setattr(ScopedCallStackContext8616, "call_deltas_for", project)
    for _ in range(2):
        checks.clear()
        result = lower_call_stack_inputs_8616(
            codegen, scoped_context=context, scoped_caller_scope=parts["caller_domain"])
        assert result.status is CallStackInputStatus8616.STABLE
        assert len(checks) == 1
        assert all(owner is context and source is artifact for owner, source in checks)


def test_replay_matches_only_its_callsite(monkeypatch, tmp_path) -> None:
    """A stable multi-call replay should never attempt a different site's binding."""
    parts, _, codegen, _, context, _ = _lowered_world(4, two_calls=True)
    trace = tmp_path / "bindings.log"
    monkeypatch.setenv("INERTIA_DEBUG_PASS_TIMES", str(trace))
    result = lower_call_stack_inputs_8616(
        codegen, scoped_context=context, scoped_caller_scope=parts["caller_domain"])
    assert result.status is CallStackInputStatus8616.STABLE
    diagnostics = trace.read_text()
    assert "binding-valid=True sites=2 plans=2" in diagnostics
    assert "authority-neq" not in diagnostics


def test_duplicate_binding_cannot_cover_a_different_callsite() -> None:
    """Reusing the first site's proof cannot authenticate the second wrapper."""
    parts, _, codegen, _, context, _ = _lowered_world(4, two_calls=True)
    first, second = _wrappers(codegen)
    second.tags[CALL_STACK_INPUT_BINDING_TAG_8616] = first.tags[CALL_STACK_INPUT_BINDING_TAG_8616]
    result = lower_call_stack_inputs_8616(
        codegen, scoped_context=context, scoped_caller_scope=parts["caller_domain"])
    assert result.status is CallStackInputStatus8616.REFUSED


def test_snapshot_replays_shared_scope_once_per_observation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two distinct wrappers can share caller replay only while observing one AST."""
    parts, _, codegen, _, _, _ = _lowered_world(0, two_calls=True)
    bindings = [wrapper.tags[CALL_STACK_INPUT_BINDING_TAG_8616] for wrapper in _wrappers(codegen)]
    assert len(bindings) == 2
    caller = bindings[0].authority.result.caller_scope
    assert caller is not None and bindings[1].authority.result.caller_scope is caller
    generator, constant = _actual_ast()
    constant.tags["bindings"] = tuple(bindings)
    from inertia.pipeline.structured_ast_output import _StructuredASTEncoder8616

    independent = _StructuredASTEncoder8616().encode(generator.cfunc, ("cfunc",))
    original = Real16InvocationDomain8616._replay_complete_8616
    visits = []

    def count(scope):
        if scope is caller:
            visits.append(scope)
        return original(scope)

    monkeypatch.setattr(Real16InvocationDomain8616, "_replay_complete_8616", count)
    first = observe_structured_ast_output_8616(generator)
    assert first.complete and first.snapshot is not None
    assert len(visits) == 1
    assert json.loads(first.snapshot.payload_json) == json.loads(json.dumps(independent))
    project = cast(angr.Project, parts["project"])
    project.loader.memory.store(0x1076, b"\x2b\xd9")
    second = observe_structured_ast_output_8616(generator)
    assert second.complete and second.snapshot is not None
    assert len(visits) == 2
    assert second.snapshot.digest != first.snapshot.digest


def test_guarded_replay_requires_a_fresh_semantic_projection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Revalidate the same guarded calls across prefix runs, rejecting an unbound clone."""
    from inertia.ir.guarded_boot_view import guarded_boot_worker_8616
    from inertia.ir.native_import_surface_cache import native_import_request_8616
    from tests.ir.test_declared_entry_pipeline_attach import _run_full_prefix
    from tests.ir.test_raw_boot_call_prefix import PREFIX_CALLEE, _guarded_return_world

    project, _, _, _ = _guarded_return_world(monkeypatch, with_arguments=True)
    project.kb.functions.function(addr=PREFIX_CALLEE, create=True)
    codegen = _caller_codegen(project, PREFIX_CALLEE)
    with native_import_request_8616(), guarded_boot_worker_8616(project):
        _run_full_prefix(project, codegen)
        source = codegen._inertia_vex_ir_artifact
        entry = codegen._inertia_declared_entry_pipeline_8616
        for edge in entry.scope.guarded_returns:
            target = Function(project.kb.functions, edge.target_addr, name="callee")
            target.prototype = SimTypeFunction([], SimTypeShort(False)).with_arch(project.arch)
            call = c.CFunctionCall("callee", target, [], tags={"ins_addr": edge.callsite_addr}, codegen=codegen)
            codegen.cfunc.statements.statements.append(c.CExpressionStatement(call, codegen=codegen))
        assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
        assert len(_wrappers(codegen)) == 3
        assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.STABLE
        _run_full_prefix(project, codegen)
        assert codegen._inertia_declared_entry_pipeline_8616 is entry
        # Validation can observe the restored prefix before the next lowering pass.
        observed = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
        assert not observed.issue_tokens(), observed.issues
        assert observed.materialized_count == 3 and observed.scope_restricted
        assert codegen._inertia_vex_ir_artifact is source
        # With no retained projection, a genuine rebuild still needs fresh reproof.
        del codegen._inertia_call_semantic_projection_8616
        _run_full_prefix(project, codegen)
        regenerated = codegen._inertia_vex_ir_artifact
        assert regenerated is not source
        outcome = lower_call_stack_inputs_8616(codegen)
        assert outcome.status is not CallStackInputStatus8616.REFUSED, outcome.to_dict()
        assert outcome.stats.materialized_count == 3
        assert len(_wrappers(codegen)) == 3
        assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.STABLE
        codegen._inertia_vex_ir_artifact = replace(regenerated)
        assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.REFUSED


@pytest.mark.parametrize("swap_source", (True, False), ids=("source", "attachment"))
def test_guarded_restore_rechecks_after_authentication(monkeypatch: pytest.MonkeyPatch, swap_source: bool) -> None:
    """A source or attachment swap during proof replay must abort before restoration."""
    from inertia.ir.guarded_boot_view import guarded_boot_worker_8616
    from inertia.ir.native_import_surface_cache import native_import_request_8616
    from inertia.ir.vex_import import apply_x86_16_vex_ir_artifact
    from inertia.semantics.call_stack_effect_pipeline import apply_x86_16_call_stack_effects_8616
    from inertia.semantics.scoped_call_projection import ScopedCallSemanticInput8616
    from tests.ir.test_declared_entry_pipeline_attach import _run_full_prefix
    from tests.ir.test_raw_boot_call_prefix import PREFIX_CALLEE, _guarded_return_world

    project, _, _, _ = _guarded_return_world(monkeypatch, with_arguments=True)
    project.kb.functions.function(addr=PREFIX_CALLEE, create=True)
    codegen = _caller_codegen(project, PREFIX_CALLEE)
    with native_import_request_8616(), guarded_boot_worker_8616(project):
        _run_full_prefix(project, codegen)
        entry = codegen._inertia_declared_entry_pipeline_8616
        semantic = codegen._inertia_vex_ir_artifact
        apply_x86_16_vex_ir_artifact(project, codegen)
        raw_ssa = codegen._inertia_vex_ir_function_ssa
        assert codegen._inertia_vex_ir_artifact is entry.bundle.artifact
        authenticate = ScopedCallSemanticInput8616.authenticates_outputs
        checked = []

        def swap_after_proof(*args):
            assert authenticate(*args)
            checked.append(True)
            if swap_source:
                monkeypatch.setattr(project, "_inertia_real16_invocation_source_8616", replace(entry.source))
            else:
                codegen._inertia_vex_ir_artifact = replace(entry.bundle.artifact)
            return True

        monkeypatch.setattr(ScopedCallSemanticInput8616, "authenticates_outputs", swap_after_proof)
        with pytest.raises(PipelineHardError):
            apply_x86_16_call_stack_effects_8616(project, codegen)
        assert checked == [True]
        assert codegen._inertia_vex_ir_artifact is not semantic
        assert codegen._inertia_vex_ir_function_ssa is raw_ssa
