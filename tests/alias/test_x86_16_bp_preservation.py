"""Require binary-owned coverage and every-return BP preservation evidence."""

import io
from dataclasses import replace
from types import SimpleNamespace

import angr
import pytest

from inertia.alias.bp_preservation import prove_bp_preservation_8616
from inertia.alias.saved_stack_store_window import _site_reaches_8616
from inertia.cli.project_loading import _build_project_from_bytes
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.frontend_function_boundary import (
    ExactFunctionRangeBoundary8616,
    exact_function_range_boundary_8616,
)
from inertia.ir import IRBlock, IRFunctionArtifact, IRInstr, IRValue, MemSpace
from inertia.ir.function_ir_registry import publish_function_ir_artifact_8616
from inertia.ir.ir_boundary_cfg import (
    IRBoundaryCoverageResult8616,
    prove_ir_boundary_coverage_8616,
)
from inertia.ir.vex_import import build_x86_16_ir_function_artifact
from tests.alias.test_x86_16_segment_stack_restore import _lift_function
from tests.ir.test_segment_call_binding_regression import (
    _coverage as _bound_binary_coverage_8616,
)
from tests.ir.test_segment_call_binding_regression import _project


def _coverage(artifact: IRFunctionArtifact) -> IRBoundaryCoverageResult8616:
    """Bind a synthetic census-free artifact's instruction and edge census."""
    project = SimpleNamespace()
    publish_function_ir_artifact_8616(project, artifact)
    instruction_addrs: set[int] = set()
    for block in artifact.blocks:
        for instruction in block.instrs:
            assert instruction.addr is not None, "synthetic fixture requires located instructions"
            instruction_addrs.add(instruction.addr)
    boundary = ExactFunctionRangeBoundary8616(
        project, artifact.function_addr, 0x100,
        frozenset(block.addr for block in artifact.blocks),
        frozenset(instruction_addrs),
        tuple((block.addr, target) for block in artifact.blocks for target in block.successor_addrs),
    )
    return prove_ir_boundary_coverage_8616(project, boundary, artifact)


def _binary_coverage(code: bytes) -> IRBoundaryCoverageResult8616:
    """Lift native bytes on the project owning them into bound coverage.

    A no-effect instruction claim is only authenticated against the decoded
    extents, exact bytes, and relifted marks of the project that owns the
    image, so binary fixtures keep their native project and exact boundary.
    """
    return _bound_binary_coverage_8616(_project(code), 0x1000, 0x1000 + len(code))


def _identity_effect(addr: int) -> IRInstr:
    """An explicit register identity effect, never a no-effect source claim."""
    return IRInstr(
        "MOV",
        IRValue(MemSpace.REG, name="ax", size=2),
        (IRValue(MemSpace.REG, name="ax", size=2),),
        size=2,
        addr=addr,
    )


@pytest.mark.parametrize("fault", [None, "template", "returning_failure", "saved_bp", "bp"])
def test_zero_allocation_native_stack_probe_preserves_bp(fault):
    """Accept only the current stack-probe bytes and a caller that restores BP."""
    origin, local = 0x2800, 0x1000
    tail = {
        "saved_bp": "c746003412 89ec 5d c3",
        "bp": "89ec 5d bd3412 c3",
    }.get(fault, "89ec 5d c3")
    caller = bytes.fromhex("55 89e5 b80000 e81700 " + tail)
    probe = bytes.fromhex("59 8bdc 2bd8 720a 3b1e c202 7204 8be3 ffe1")
    if fault == "template":
        probe = b"\x5a" + probe[1:]
    failure = bytes.fromhex("bdefbe ffe1" if fault == "returning_failure" else "ebfe 909090")
    parent = _build_project_from_bytes(
        caller.ljust(32, b"\x90") + probe + failure, base_addr=origin, entry_point=origin,
    )
    project = _build_project_from_bytes(caller, base_addr=local, entry_point=local)
    project._inertia_original_project = parent
    project._inertia_original_linear_delta = origin - local
    coverage = _bound_binary_coverage_8616(project, local, local + len(caller))
    assert coverage.complete

    proof = prove_bp_preservation_8616(coverage)

    assert proof.complete is (fault is None), proof.failure


@pytest.mark.parametrize("code,accepted", (
    ("55 89 e5 89 ec 5d c3", True),
    ("55 5d bd 12 34 c3", False),
    ("bd 12 34 c3", False),
    ("55 5d c3", True),
    ("90 55 5d c3", True),
    ("bd 12 34 55 5d c3", False),
    ("90 c3", True),
    ("55 8e d0 5d c3", False),
    ("55 89 e5 c7 46 00 12 34 89 ec 5d c3", False),
    ("66 bd 12 34 56 78 c3", False),
    ("55 89 e3 89 07 5d c3", False),
))
def test_binary_bp_preservation_requires_restoration_at_return(code: str, accepted: bool) -> None:
    """Whole-callee preservation is stronger than observing a POP BP."""
    coverage = _binary_coverage(bytes.fromhex(code))
    assert coverage.complete
    result = prove_bp_preservation_8616(coverage)
    assert result.complete is accepted
    assert result.classified_fact_count == result.materialized_count == int(accepted)
    assert result.failure_count == int(not accepted)
    assert not replace(result, materialized_count=0).complete
    assert not replace(result, coverage=replace(coverage, artifact=replace(coverage.artifact))).complete


@pytest.mark.parametrize("code", (
    "89 07 55 89 e5 5d c3",
    "55 89 e5 5d 89 07 c3",
))
def test_cross_selector_store_outside_saved_bp_lifetime_is_not_a_clobber(code: str) -> None:
    """Only writes that can reach a later saved-byte read need disjointness."""
    proof = prove_bp_preservation_8616(_binary_coverage(bytes.fromhex(code)))
    assert proof.complete


@pytest.mark.parametrize("backedge", (False, True))
def test_saved_byte_lifetime_keeps_instruction_order_and_backedges(backedge: bool) -> None:
    """A later write reaches an earlier restore only through a real CFG cycle."""
    artifact = IRFunctionArtifact(0x1000, (
        IRBlock(0x1000, successor_addrs=(0x1010,)),
        IRBlock(0x1010, successor_addrs=((0x1000,) if backedge else ())),
    ))
    assert _site_reaches_8616(artifact, (0x1000, 2), (0x1000, 1)) is backedge
    assert _site_reaches_8616(artifact, (0x1000, 1), (0x1000, 2))


@pytest.mark.parametrize("clobber", (False, True))
def test_bp_preservation_closes_both_return_paths(clobber: bool) -> None:
    """A single clobbering exit rejects an otherwise preserving branch."""
    # TEST AX,AX; JZ second; RET; second: [MOV BP,42 | NOP]; RET.
    code = bytes.fromhex("85c0 7401 c3 " + ("bd2a00" if clobber else "90") + " c3")
    coverage = _binary_coverage(code)
    assert coverage.complete
    assert sum(instruction.op == "RET" for block in coverage.artifact.blocks for instruction in block.instrs) == 2
    result = prove_bp_preservation_8616(coverage)
    assert result.complete is (not clobber)


@pytest.mark.parametrize("terminal", ("CALL", "INT", "MOV"))
def test_unknown_callee_effects_do_not_become_preservation(terminal: str) -> None:
    """Calls, external effects and nonreturning terminal blocks stay refused."""
    head = _identity_effect(0x1000) if terminal == "MOV" else IRInstr(terminal, None, (), addr=0x1000)
    artifact = IRFunctionArtifact(0x1000, (IRBlock(0x1000, instrs=(
        head,
        *((IRInstr("RET", None, (), addr=0x1001),) if terminal != "MOV" else ()),
    )),))
    assert not prove_bp_preservation_8616(_coverage(artifact)).complete


def test_same_instruction_clobber_cannot_borrow_a_restore_fact() -> None:
    """One address identifying a restore does not authorize a second BP write."""
    artifact = _lift_function(bytes.fromhex("55 5d c3"))
    block = artifact.blocks[0]
    clobber = IRInstr("MOV", IRValue(MemSpace.REG, name="bp", size=2),
                      (IRValue(MemSpace.CONST, const=42, size=2),), size=2, addr=0x1001)
    artifact = replace(artifact, blocks=(replace(block, instrs=(*block.instrs[:-1], clobber, block.instrs[-1])),))
    assert not prove_bp_preservation_8616(_coverage(artifact)).complete


@pytest.mark.parametrize("clobber", (False, True))
def test_bp_preservation_propagates_clobber_through_loop(clobber: bool) -> None:
    """A stable loop preserves incoming BP; a backedge clobber reaches its exit."""
    # MOV CX,2; loop: DEC CX; [MOV BP,42 | NOP]; JNZ loop; RET.
    body = "bd2a00 75fa" if clobber else "90 75fc"
    coverage = _binary_coverage(bytes.fromhex("b90200 49 " + body + " c3"))
    assert coverage.complete
    assert any(block.addr in block.successor_addrs for block in coverage.artifact.blocks)
    assert prove_bp_preservation_8616(coverage).complete is (not clobber)


def test_binary_loop_proof_requires_complete_real_frontend_census() -> None:
    """Prove an actual framed loop only while its terminal JMP survives import."""
    code = bytes.fromhex("55 89 e5 b9 02 00 49 75 fd eb 00 5d c3")
    project = angr.Project(io.BytesIO(code), main_opts={
        "backend": "blob", "arch": Arch86_16(), "base_addr": 0x1000, "entry_point": 0x1000,
    }, auto_load_libs=False)
    boundary = exact_function_range_boundary_8616(project, 0x1000, 0x1000 + len(code))
    assert boundary is not None
    artifact = build_x86_16_ir_function_artifact(project, boundary)
    publish_function_ir_artifact_8616(project, artifact)
    coverage = prove_ir_boundary_coverage_8616(project, boundary, artifact)
    assert prove_bp_preservation_8616(coverage).complete
    assert any(item.op == "JMP" for block in artifact.blocks for item in block.instrs)
    corrupted = replace(artifact, blocks=tuple(
        replace(block, instrs=tuple(item for item in block.instrs if item.op != "JMP"))
        for block in artifact.blocks
    ))
    assert not prove_bp_preservation_8616(replace(coverage, artifact=corrupted)).complete
