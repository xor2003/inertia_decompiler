"""Readiness shares work within one observation and detects later mutation.

Layer: Pipeline regression tests.
Responsibility: bound repeated stage reads without weakening source currency.
"""

import hashlib
import json
import sys
from collections import Counter
from types import SimpleNamespace

import pytest

from inertia.ir import function_ir_registry as raw_registry
from inertia.ir import function_readiness_contracts as contracts
from inertia.ir import function_ssa_registry as ssa_registry
from inertia.ir.function_lifecycle import FunctionStageFailure8616, FunctionStageVerdict8616
from inertia.ir.function_readiness_contracts import FunctionLifecycleStage8616 as Stage
from inertia.ir.function_ssa_registry import function_ssa_artifact_at_address_8616
from inertia.pipeline import function_readiness as owner
from tests.pipeline.test_function_readiness import BASE, MOV_AX_BX_RET, MOV_AX_DX_RET, _project

pytestmark = pytest.mark.decompiler


def _install_monitorable_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    """Observe source twins of the Cython entry points with Python monitoring."""
    from tests.ir.source_module import load_source_module

    # PY_RETURN events require Python frames for each observed entry point.
    local_owner = load_source_module(owner.__name__)
    monkeypatch.setitem(globals(), "owner", local_owner)
    for alias, module, entry in (
        ("raw_registry", raw_registry, "registered_function_ir_artifact_8616"),
        ("ssa_registry", ssa_registry, "registered_function_ssa_artifact_8616"),
        ("contracts", contracts, "function_artifact_body_digest_8616"),
    ):
        source = load_source_module(module.__name__)
        monkeypatch.setitem(globals(), alias, source)
        monkeypatch.setattr(local_owner, entry, vars(source)[entry])


@pytest.mark.parametrize("mutation", ("evidence", "source"))
def test_observation_shares_stage_and_body_reads_but_never_next_observation(mutation: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """A shared native body is read once. A later edit must still revoke it."""
    _install_monitorable_entries(monkeypatch)
    project, _ = _project(MOV_AX_BX_RET)
    artifact = function_ssa_artifact_at_address_8616(project, BASE).artifact
    assert artifact is not None
    outputs = [SimpleNamespace(body=artifact, tag=stage) for stage in (Stage.ALIAS, Stage.WIDENING, Stage.TYPES)]
    for index, stage in enumerate((Stage.ALIAS, Stage.WIDENING, Stage.TYPES)):
        owner.record_function_stage_evidence_8616(
            project, BASE, stage, producer="observation_scope_test", outputs=(outputs[index],),
            upstream=tuple((prior, outputs[j]) for j, prior in enumerate((Stage.ALIAS, Stage.WIDENING)[:index])),
        )

    stages: Counter[Stage] = Counter()
    registries: Counter[str] = Counter()
    bodies = 0
    stage_code = owner._live_fingerprints_8616.__code__
    body_code = contracts.function_artifact_body_digest_8616.__code__
    raw_code = raw_registry.registered_function_ir_artifact_8616.__code__
    ssa_code = ssa_registry.registered_function_ssa_artifact_8616.__code__
    codes = (stage_code, body_code, raw_code, ssa_code)

    def observe(code: object, offset: int, result: object) -> None:
        """Count actual producers without replacing identity-bound functions."""
        nonlocal bodies
        frame = sys._getframe(1)
        if code is stage_code:
            stages[frame.f_locals["evidence"].stage] += 1
        elif code is raw_code:
            registries["raw"] += 1
        elif code is ssa_code:
            registries["ssa"] += 1
        elif frame.f_back.f_code is owner._typed_evidence_fingerprint_8616.__code__:
            bodies += 1

    sys.monitoring.use_tool_id(4, "readiness-observation-test")
    try:
        sys.monitoring.register_callback(4, sys.monitoring.events.PY_RETURN, observe)
        for code in codes:
            sys.monitoring.set_local_events(4, code, sys.monitoring.events.PY_RETURN)
        readiness = owner.function_stage_readiness_8616(project, BASE, Stage.TYPES)
    finally:
        for code in codes:
            sys.monitoring.set_local_events(4, code, 0)
        sys.monitoring.register_callback(4, sys.monitoring.events.PY_RETURN, None)
        sys.monitoring.free_tool_id(4)

    assert readiness.verdict is FunctionStageVerdict8616.CURRENT
    assert stages == {Stage.ALIAS: 1, Stage.WIDENING: 1, Stage.TYPES: 1}
    assert bodies == 1
    assert registries == {"raw": 1, "ssa": 1}

    if mutation == "evidence":
        outputs[0].tag = "changed"
        failure = FunctionStageFailure8616.UPSTREAM_EVIDENCE_CHANGED
    else:
        project.loader.memory.store(BASE, MOV_AX_DX_RET)
        failure = FunctionStageFailure8616.SOURCE_REVISION_CHANGED
    readiness = owner.function_stage_readiness_8616(project, BASE, Stage.TYPES)
    assert readiness.verdict is FunctionStageVerdict8616.STALE
    assert readiness.failure is failure


def test_ir_authority_alive_uses_the_recording_fingerprint_scheme() -> None:
    """Live IR authority fingerprints share the scheme that records declared inputs.

    A composed ``ir:<qualname>:<body digest>`` fingerprint once replaced the
    generic evidence walk here while declared items kept the walk's own
    projection of the same bodies. Every recorded IR input then compared
    stale and the Alias stage was refused as ``upstream_evidence_changed``.
    The one encoder now gives an artifact its owned body digest on both
    sides; a digest composed from any other projection stays foreign.
    """
    project, _function = _project(MOV_AX_BX_RET)
    artifact = function_ssa_artifact_at_address_8616(project, BASE).artifact
    assert artifact is not None
    recorded = owner._evidence_fingerprint_8616(artifact)
    assert isinstance(recorded, str)
    walk = owner._EvidenceFingerprintWalk8616()
    assert owner._ir_authority_alive_8616((artifact, None), (recorded,), walk)
    body_digest = contracts.function_artifact_body_digest_8616(artifact)
    assert body_digest is not None
    assert recorded == f"ir:{type(artifact).__qualname__}:{body_digest}"
    projected = json.dumps(artifact.to_dict(), sort_keys=True, allow_nan=False)
    foreign = "dict:" + hashlib.sha256(projected.encode("utf-8")).hexdigest()
    assert not owner._ir_authority_alive_8616((artifact,), (foreign,), walk)


def test_artifact_body_digest_covers_the_to_dict_projection() -> None:
    """Every field the diagnostic projection of an artifact carries moves its owned digest.

    The readiness fingerprint of an IR artifact is its canonical body digest.
    That is only a sound substitute for the ``to_dict`` projection when each
    field of that projection is visible in the digest: instruction opcode,
    operands and size, definition addresses, call effects and origins, block
    refusals and successors, provenance fields dataclass equality ignores,
    block order, and the non-block payload.
    """
    from dataclasses import replace

    from inertia.ir.core import IRBlock, IRInstr, IRRefusal, IRValue, MemSpace
    from inertia.ir.function_artifact import IRFunctionArtifact

    def value(space: MemSpace, name: str, offset: int = 0, **extra: object) -> IRValue:
        """Build one typed IR value with optional provenance fields."""
        return IRValue(space, name=name, offset=offset, size=2, **extra)

    first = IRInstr(
        op="MOV", dst=value(MemSpace.REG, "ax"),
        args=(value(MemSpace.REG, "bx", source_tmp=3),), size=2, addr=BASE,
    )
    second = IRInstr(
        op="ADD", dst=value(MemSpace.REG, "cx"),
        args=(value(MemSpace.REG, "dx", memory_access_insn=BASE + 1),), size=2, addr=BASE + 2,
    )
    blocks = (
        IRBlock(addr=BASE, instrs=(first,), successor_addrs=(BASE + 2,)),
        IRBlock(addr=BASE + 2, instrs=(second,)),
    )
    base = IRFunctionArtifact(function_addr=BASE, blocks=blocks)
    base_digest = contracts.function_artifact_body_digest_8616(base)
    assert base_digest is not None
    assert contracts.function_artifact_body_digest_8616(
        replace(base, summary={"probe": 1})
    ) != base_digest
    mutations: tuple[IRFunctionArtifact, ...] = (
        replace(base, function_addr=BASE + 1),
        replace(base, blocks=(blocks[1], blocks[0])),
        replace(base, blocks=(replace(blocks[0], instrs=(replace(first, op="SUB"),)), blocks[1])),
        replace(base, blocks=(replace(blocks[0], instrs=(replace(first, size=4),)), blocks[1])),
        replace(base, blocks=(replace(blocks[0], instrs=(replace(first, addr=BASE + 1),)), blocks[1])),
        replace(base, blocks=(replace(blocks[0], instrs=(replace(first, dst=value(MemSpace.REG, "si")),)), blocks[1])),
        replace(base, blocks=(replace(blocks[0], instrs=(replace(first, args=(value(MemSpace.REG, "di"),)),)), blocks[1])),
        replace(base, blocks=(
            replace(blocks[0], instrs=(replace(first, args=(value(MemSpace.REG, "bx", source_tmp=4),)),)),
            blocks[1],
        )),
        replace(base, blocks=(
            replace(blocks[0], instrs=(replace(first, args=(value(MemSpace.REG, "bx"),)),)),
            blocks[1],
        )),
        replace(base, blocks=(replace(blocks[0], successor_addrs=()), blocks[1])),
        replace(base, blocks=(replace(blocks[0], instrs=()), blocks[1])),
        replace(base, blocks=(replace(blocks[0], refusals=(IRRefusal("probe", "first", BASE),)), blocks[1])),
        replace(base, refusals=(IRRefusal("probe", "function", None),)),
    )
    for mutated in mutations:
        digest = contracts.function_artifact_body_digest_8616(mutated)
        assert digest is not None
        assert digest != base_digest


@pytest.mark.parametrize(("native", "observations"), [(False, 1), (True, 2)])
def test_readiness_shares_live_coordinate_observation_only_within_one_admission(monkeypatch: pytest.MonkeyPatch, native: bool, observations: int) -> None:
    """Two projections of one effect must agree, then revoke after the callee changes."""
    from inertia.ir.call_stack_coordinates import IRCallStackCoordinateObservation8616, IRCallStackCoordinates8616
    from inertia.ir.core import IRCallStackEffect8616
    from tests.semantics.test_callee_stack_effects import _effect

    project, _ = _project(MOV_AX_BX_RET)
    assert function_ssa_artifact_at_address_8616(project, BASE).artifact is not None
    _, source, _, coordinates = _effect("c3")
    effect = IRCallStackEffect8616(net_stack_delta=0, stack_coordinates=coordinates)
    projection = IRCallStackEffect8616(net_stack_delta=0, stack_coordinates=coordinates, bp_preserved=True)
    for stage in (Stage.ALIAS, Stage.WIDENING):
        owner.record_function_stage_evidence_8616(
            project, BASE, stage, producer="live_coordinate_test",
            outputs=(effect if stage is Stage.ALIAS else projection,),
            upstream=() if stage is Stage.ALIAS else ((Stage.ALIAS, effect),),
        )
    fresh = IRCallStackCoordinates8616._observe_fresh
    reads = []

    def count_reads(self: IRCallStackCoordinates8616) -> IRCallStackCoordinateObservation8616:
        reads.append(self)
        return fresh(self)

    monkeypatch.setattr(IRCallStackCoordinates8616, "_observe_fresh", count_reads)
    evaluate = owner._native_stage_admission_8616 if native else owner.function_stage_readiness_8616
    check = evaluate(project, BASE, Stage.WIDENING)
    assert check.verdict is FunctionStageVerdict8616.CURRENT
    assert len(reads) == observations
    source.loader.memory.store(0x1010, b"\xc2")
    check = evaluate(project, BASE, Stage.WIDENING)
    assert check.verdict is FunctionStageVerdict8616.STALE
    assert len(reads) == observations + 1


def test_native_pass_transaction_evidence_tracks_mutations() -> None:
    """Native transaction fields remain observable without a Python instance dictionary."""
    from inertia.postprocess.pass_transaction import PostprocessPassTransactionState8616

    state = PostprocessPassTransactionState8616(baseline_summary=None, known_cycle_path=None)
    before = owner._evidence_fingerprint_8616(state)
    assert before is not None
    state.accept_change("cleanup")
    after = owner._evidence_fingerprint_8616(state)
    assert after is not None and before != after
    state.known_cycle_path = object()
    assert owner._evidence_fingerprint_8616(state) is None


def test_native_admission_revalidates_after_successful_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    """A callee edit after the initial observation must block final authorization."""
    from inertia.ir.call_stack_coordinates import IRCallStackCoordinateObservation8616, IRCallStackCoordinates8616
    from inertia.ir.core import IRCallStackEffect8616
    from tests.semantics.test_callee_stack_effects import _effect

    project, _ = _project(MOV_AX_BX_RET)
    assert function_ssa_artifact_at_address_8616(project, BASE).artifact is not None
    _, source, _, coordinates = _effect("c3")
    effect = IRCallStackEffect8616(net_stack_delta=0, stack_coordinates=coordinates)
    owner.record_function_stage_evidence_8616(
        project, BASE, Stage.ALIAS, producer="callee_currency", outputs=(effect,),
    )
    fresh = IRCallStackCoordinates8616._observe_fresh

    def mutate_after_read(self: IRCallStackCoordinates8616) -> IRCallStackCoordinateObservation8616:
        """Preserve this observation while invalidating its source for the next read."""
        result = fresh(self)
        source.loader.memory.store(0x1010, b"\xc2")
        return result

    monkeypatch.setattr(IRCallStackCoordinates8616, "_observe_fresh", mutate_after_read)
    check = owner._native_stage_admission_8616(project, BASE, Stage.ALIAS)
    assert check.verdict is FunctionStageVerdict8616.STALE
    assert check.blocking_stage is Stage.ALIAS
