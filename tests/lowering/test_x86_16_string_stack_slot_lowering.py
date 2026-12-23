"""A string store through a segment proven to be the stack names the frame slot its index proves."""

from __future__ import annotations

import dataclasses
import io
from types import SimpleNamespace

import angr
import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CConstant,
    CFunctionCall,
    CStatements,
    CVariable,
)
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable

from inertia.alias.alias_model import _stack_storage_facts_for_segmented_address_8616
from inertia.alias.segment_stack_restore import build_x86_16_segment_stack_restore_artifact
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.bootstrap import apply_x86_16_bootstrap
from inertia.frontend.x86_16.lift_86_16 import (
    Lifter86_16,  # noqa: F401 -- register the native lifter for standalone tests
)
from inertia.ir import build_x86_16_function_ssa
from inertia.ir.analysis.stack_frame_ir import (
    BPFrameCoordinateEvidence8616,
    FrameAccessArtifact,
    FrameCoordinateStats8616,
    FrameCoordinateStatus8616,
)
from inertia.ir.segment_state import build_x86_16_segment_state_artifact
from inertia.ir.string_effects import build_x86_16_typed_string_effect_artifact
from inertia.ir.vex_import import build_x86_16_ir_function_artifact
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.lowering.gp_register_state import runtime_gp_state_expr_8616
from inertia.lowering.segmented_memory_lowering import lower_runtime_ss_segment_helpers_to_stack_8616
from inertia.lowering.stack_variable_coordinates import stack_variable_coordinate_registry_8616
from inertia.semantics.string_instruction_artifact import StringInstructionArtifact, StringInstructionRecord

pytestmark = pytest.mark.decompiler

_FUNCTION = 0x4010
#: ``push bp; mov bp,sp; cld; lea di,[bp-0x14]; lea si,[bp-0x10]; push ss; pop es; movsb; ret``:
#: a byte copy into the stack with the direction flag cleared first. The ``movsb`` sits at 0x100C.
_BYTE_COPY_AFTER_CLD = bytes.fromhex("55 8b ec fc 8d 7e ec 8b 76 f0 16 07 a4 c3")
#: ``push bp; mov bp,sp; cld; lea di,[bp-0x14]; push ss; pop es; movsw; mov bx,[bp-0x14]; pop bp; ret``:
#: MS C 5.1's word copy of a structure into the stack. The ``movsw`` sits at 0x1009.
_WORD_COPY_AFTER_CLD = bytes.fromhex("55 8b ec fc 8d 7e ec 16 07 a5 8b 5e ec 5d c3")


class _DummyCodegen:
    def __init__(self, project):
        self._idx = 0
        self.project = project
        self.cstyle_null_cmp = False

    def next_idx(self, _name: str) -> int:
        self._idx += 1
        return self._idx

    def next_node_idx(self) -> int:
        return self.next_idx("")

    def next_ident(self, name: str) -> str:
        return name


def _codegen(facts):
    """Return a project and a codegen that holds the stack ``facts`` of its function."""
    project = SimpleNamespace(
        arch=Arch86_16(),
        kb=SimpleNamespace(functions=SimpleNamespace(function=lambda **kwargs: None)),
    )
    codegen = _DummyCodegen(project)
    root = CStatements([], addr=_FUNCTION, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        addr=_FUNCTION,
        statements=root,
        body=root,
        arg_list=[],
        variables_in_use={},
        unified_local_vars={},
    )
    # A standard ``push bp`` frame: every stack variable sits two bytes below its ``bp`` offset.
    codegen._inertia_vex_ir_frame = FrameAccessArtifact(
        bp_coordinate=BPFrameCoordinateEvidence8616(
            status=FrameCoordinateStatus8616.PROVEN,
            bp_entry_sp_delta=-2,
            detail="standard push-bp frame",
            stats=FrameCoordinateStats8616(1, 1, 1, 1, 0),
        )
    )
    codegen._inertia_semantic_alias_facts = list(facts)
    return project, codegen


def _reg(project, name: str, codegen) -> CVariable:
    offset, size = project.arch.registers[name]
    return CVariable(SimRegisterVariable(offset, size, name=f"v_{name}"), codegen=codegen)


def _const(value: int, codegen) -> CConstant:
    return CConstant(value, SimTypeShort(False), codegen=codegen)


def _bp_offset(codegen, variable) -> int:
    """Return the ``bp`` displacement a lowered stack variable addresses."""
    projection = stack_variable_coordinate_registry_8616(codegen).for_variable(variable)
    assert projection is not None
    return projection.bp_offset


def _copy_facts(code: bytes, mnemonic: str, width: int, instruction_addr: int):
    """Lift one copy and return its IR artifact and typed string effects."""
    apply_x86_16_bootstrap()
    project = angr.Project(
        io.BytesIO(code),
        main_opts={
            "backend": "blob",
            "arch": Arch86_16(),
            "base_addr": 0x1000,
            "entry_point": 0x1000,
        },
    )
    cfg = project.analyses.CFGFast(normalize=True)
    artifact = build_x86_16_ir_function_artifact(project, cfg.functions[0x1000])
    restoration = build_x86_16_segment_stack_restore_artifact(artifact)
    state = build_x86_16_segment_state_artifact(
        artifact,
        function_ssa=build_x86_16_function_ssa(artifact),
        restore_sources=restoration.restore_sources,
    )
    effects = build_x86_16_typed_string_effect_artifact(
        StringInstructionArtifact(
            records=(
                StringInstructionRecord(
                    index=0,
                    family="movs",
                    mnemonic=mnemonic,
                    repeat_kind="none",
                    width=width,
                    source_segment="ds",
                    destination_segment="es",
                    direction_mode="unknown",
                    zero_seeded_accumulator=None,
                    zf_sensitive=False,
                    instruction_addr=instruction_addr,
                ),
            ),
        ),
        segment_state_artifact=state,
    )
    return artifact, effects


@pytest.fixture(scope="module", params=[("movsb", 1, 0x100C, _BYTE_COPY_AFTER_CLD), ("movsw", 2, 0x1009, _WORD_COPY_AFTER_CLD)])
def copy_facts(request):
    """The IR artifact and typed string effects of the byte copy and of the word copy."""
    mnemonic, width, address, code = request.param
    return width, address, _copy_facts(code, mnemonic, width, address)


def _helper(project, codegen, macro: str, register: str, addend: int, address: int, *, provenance=True):
    """Return ``SEG_<macro>(<register>, <addend> + bp)`` with the string instruction as its provenance."""
    bp = runtime_gp_state_expr_8616("bp", codegen=codegen, function_addr=_FUNCTION)
    tags = {"inertia_source_instruction_addrs": (address,)} if provenance else {}
    return CFunctionCall(
        macro,
        None,
        [_reg(project, register, codegen), CBinaryOp("Add", _const(addend, codegen), bp, codegen=codegen)],
        codegen=codegen,
        tags=tags,
    )


def _sink(codegen) -> CVariable:
    sink = CVariable(SimStackVariable(-0x42, 2, base="bp", name="sink", region=_FUNCTION), codegen=codegen)
    codegen.cfunc.variables_in_use[sink.variable] = sink
    return sink


def _lower(project, codegen, statements) -> bool:
    codegen.cfunc.statements = CStatements(statements, addr=_FUNCTION, codegen=codegen)
    codegen.cfunc.body = codegen.cfunc.statements
    return lower_runtime_ss_segment_helpers_to_stack_8616(codegen, project=project)


def _byte_fact() -> object:
    return _stack_storage_facts_for_segmented_address_8616("ss", -0x14, 1, region=_FUNCTION)


def test_a_stack_bound_string_byte_store_names_the_slot_its_ss_read_names(copy_facts) -> None:
    width, address, (artifact, effects) = copy_facts
    if width != 1:
        pytest.skip("the word copy stores through byte lanes, which the next test refuses")
    project, codegen = _codegen([_byte_fact()])
    codegen._inertia_vex_ir_artifact, codegen._inertia_string_effect_artifact = artifact, effects
    store = _helper(project, codegen, "SEG_U8", "es", 0xFFEC, address)
    # The later read of the copied byte through the stack register.
    read = _helper(project, codegen, "SEG_U8", "ss", 0xFFEC, address)
    statements = [
        CAssignment(store, _const(0x34, codegen), codegen=codegen),
        CAssignment(_sink(codegen), read, codegen=codegen),
    ]

    assert _lower(project, codegen, statements) is True

    lhs = statements[0].lhs
    assert isinstance(lhs, CVariable) and isinstance(lhs.variable, SimStackVariable)
    assert _bp_offset(codegen, lhs.variable) == -0x14 and lhs.variable.size == 1
    # One storage: the read through the stack register names the very variable the store wrote.
    read_variables = [
        node.variable
        for node in _iter_c_nodes_deep_8616(statements[1].rhs)
        if isinstance(node, CVariable) and isinstance(node.variable, SimStackVariable)
    ]
    assert read_variables == [lhs.variable]
    assert codegen._inertia_runtime_ss_helper_candidate_count_8616 == 2
    assert codegen._inertia_runtime_ss_helper_materialized_count_8616 == 2
    assert codegen._inertia_runtime_ss_helper_refused_count_8616 == 0


def test_a_stack_bound_string_load_names_the_slot_too(copy_facts) -> None:
    width, address, (artifact, effects) = copy_facts
    project, codegen = _codegen([_byte_fact()])
    codegen._inertia_vex_ir_artifact, codegen._inertia_string_effect_artifact = artifact, effects
    statements = [CAssignment(_sink(codegen), _helper(project, codegen, "SEG_U8", "es", 0xFFEC, address), codegen=codegen)]

    assert _lower(project, codegen, statements) is (width == 1)

    rhs = statements[0].rhs
    if width == 1:
        assert isinstance(rhs, CVariable) and _bp_offset(codegen, rhs.variable) == -0x14


def test_the_byte_lanes_of_a_word_element_stay_segment_helpers(copy_facts) -> None:
    """A ``movsw`` store is two byte helpers: neither is the whole element, so neither names a slot."""
    width, address, (artifact, effects) = copy_facts
    if width != 2:
        pytest.skip("the byte copy has one whole-element helper")
    project, codegen = _codegen([_byte_fact()])
    codegen._inertia_vex_ir_artifact, codegen._inertia_string_effect_artifact = artifact, effects
    low = _helper(project, codegen, "SEG_U8", "es", 0xFFEC, address)
    high = _helper(project, codegen, "SEG_U8", "es", 0xFFED, address)
    statements = [
        CAssignment(low, _const(0x34, codegen), codegen=codegen),
        CAssignment(high, _const(0x12, codegen), codegen=codegen),
    ]

    assert _lower(project, codegen, statements) is False

    assert statements[0].lhs is low and statements[1].lhs is high
    assert codegen._inertia_runtime_ss_helper_refused_count_8616 == 2


def test_without_the_typed_facts_the_store_stays_a_segment_helper(copy_facts) -> None:
    """The control: no IR facts on the codegen, so nothing proves the segment is the stack."""
    _width, address, _facts = copy_facts
    project, codegen = _codegen([_byte_fact()])
    store = _helper(project, codegen, "SEG_U8", "es", 0xFFEC, address)
    statements = [CAssignment(store, _const(0x34, codegen), codegen=codegen)]

    assert _lower(project, codegen, statements) is False

    assert statements[0].lhs is store


def test_a_refused_slot_keeps_the_store_a_segment_helper(copy_facts) -> None:
    """The control: the same rows with the segment identity unproven refuse by type."""
    _width, address, (artifact, effects) = copy_facts
    unproven = type(effects)(
        records=(dataclasses.replace(effects.records[0], destination_on_stack=False),),
        refusal_kinds=effects.refusal_kinds,
    )
    project, codegen = _codegen([_byte_fact()])
    codegen._inertia_vex_ir_artifact, codegen._inertia_string_effect_artifact = artifact, unproven
    store = _helper(project, codegen, "SEG_U8", "es", 0xFFEC, address)
    statements = [CAssignment(store, _const(0x34, codegen), codegen=codegen)]

    assert _lower(project, codegen, statements) is False

    assert statements[0].lhs is store


def test_a_slot_reached_at_another_width_stays_a_segment_helper(copy_facts) -> None:
    """A word fact covers the byte: one slot with two widths would have two storages."""
    _width, address, (artifact, effects) = copy_facts
    project, codegen = _codegen([
        _byte_fact(),
        _stack_storage_facts_for_segmented_address_8616("ss", -0x14, 2, region=_FUNCTION),
    ])
    codegen._inertia_vex_ir_artifact, codegen._inertia_string_effect_artifact = artifact, effects
    store = _helper(project, codegen, "SEG_U8", "es", 0xFFEC, address)
    statements = [CAssignment(store, _const(0x34, codegen), codegen=codegen)]

    assert _lower(project, codegen, statements) is False

    assert statements[0].lhs is store


def test_another_segment_register_and_an_untagged_helper_stay_segment_helpers(copy_facts) -> None:
    _width, address, (artifact, effects) = copy_facts
    project, codegen = _codegen([_byte_fact()])
    codegen._inertia_vex_ir_artifact, codegen._inertia_string_effect_artifact = artifact, effects
    through_ds = _helper(project, codegen, "SEG_U8", "ds", 0xFFEC, address)
    untagged = _helper(project, codegen, "SEG_U8", "es", 0xFFEC, address, provenance=False)
    statements = [
        CAssignment(through_ds, _const(1, codegen), codegen=codegen),
        CAssignment(untagged, _const(2, codegen), codegen=codegen),
    ]

    assert _lower(project, codegen, statements) is False

    assert statements[0].lhs is through_ds and statements[1].lhs is untagged
