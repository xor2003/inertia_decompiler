"""Exact call occurrence provenance survives owned AST rollback."""

from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CFunction,
    CFunctionCall,
    CGoto,
    CLabel,
    CStatements,
    CVariable,
)
from angr.sim_type import SimTypeChar, SimTypeFunction
from angr.sim_variable import SimStackVariable

from inertia.lowering.stack_variable_coordinates import (
    machine_bp_offset_for_stack_variable_8616,
    record_stack_variable_coordinate_projection_8616,
    stack_variable_coordinate_registry_8616,
)
from inertia.postprocess.decompiler_postprocess_stage import (
    _clone_codegen_for_validation_summary_8616,
    _restore_codegen_cfunc,
    _restore_codegen_inertia_metadata_8616,
    _snapshot_codegen_cfunc,
    _snapshot_codegen_inertia_metadata_8616,
)
from tests.structuring.test_x86_16_call_return_conditions import _summary, _surface


class SharedCall(CFunctionCall):
    def __deepcopy__(self, memo):
        return self


def test_rollback_keeps_exact_coordinate_of_renamed_anonymous_stack_variable():
    _, codegen, _ = _surface()
    prototype = SimTypeFunction([], SimTypeChar()).with_arch(codegen.project.arch)
    assert isinstance(prototype, SimTypeFunction)
    codegen.cfunc = CFunction(
        0x22AA, "sample", prototype, [], codegen.cfunc.statements, {},
        SimpleNamespace(), codegen=codegen,
    )
    original = SimStackVariable(-3, 1, base="bp", name="local_1")
    original_cvar = CVariable(original, variable_type=SimTypeChar(), codegen=codegen)
    record_stack_variable_coordinate_projection_8616(
        codegen, variable=original, cvar=original_cvar, bp_offset=-1,
        entry_sp_offset=-3, size=1, display_name="local_1",
    )
    original.name = "local_bp_minus_1"
    decoy = SimStackVariable(-3, 1, base="bp", name="local_1")
    decoy_cvar = CVariable(decoy, variable_type=SimTypeChar(), codegen=codegen)
    codegen.cfunc.statements.statements = [original_cvar, decoy_cvar]
    snapshot = _snapshot_codegen_cfunc(codegen)
    metadata = _snapshot_codegen_inertia_metadata_8616(codegen)
    for _ in range(2):
        assert _restore_codegen_cfunc(codegen, snapshot)
        _restore_codegen_inertia_metadata_8616(codegen, metadata)
        restored, unrelated = codegen.cfunc.statements.statements
        assert not codegen.cfunc.tags
        assert restored.variable is not original
        assert isinstance(restored.variable, SimStackVariable)
        assert isinstance(unrelated.variable, SimStackVariable)
        assert machine_bp_offset_for_stack_variable_8616(codegen, restored.variable) == -1
        assert stack_variable_coordinate_registry_8616(codegen).for_variable(unrelated.variable) is None


@pytest.mark.parametrize("shared", [False, True])
@pytest.mark.parametrize("count", [1, 2])
def test_rollback_rekeys_exact_occurrences_repeatedly(shared, count):
    _, codegen, _ = _surface()
    codegen.cfunc.codegen = codegen
    summary = _summary()
    cls = SharedCall if shared else CFunctionCall
    calls = [cls("unresolved", None, [], codegen=codegen,
                 tags={"ins_addr": summary.callsite_addr}) for _ in range(count)]
    codegen.cfunc.statements.statements = calls
    stale = CFunctionCall("unresolved", None, [], codegen=codegen)
    codegen._inertia_callsite_summaries = {id(call): summary for call in calls}
    codegen._inertia_callsite_summaries[id(stale)] = summary
    snapshot = _snapshot_codegen_cfunc(codegen)
    metadata = _snapshot_codegen_inertia_metadata_8616(codegen)
    for _ in range(2):
        assert _restore_codegen_cfunc(codegen, snapshot)
        _restore_codegen_inertia_metadata_8616(codegen, metadata)
        restored = codegen.cfunc.statements.statements
        assert codegen._inertia_callsite_summaries == {id(call): summary for call in restored}
        assert all((left is right) == shared for left, right in zip(calls, restored, strict=True))
        assert not any("rollback_call" in key for key in codegen.cfunc.statements.tags)


def test_repeated_restore_does_not_admit_removed_clone():
    _, codegen, _ = _surface()
    codegen.cfunc.codegen = codegen
    call = CFunctionCall("unresolved", None, [], codegen=codegen)
    codegen.cfunc.statements.statements = [call]
    codegen._inertia_callsite_summaries = {id(call): _summary()}
    snapshot = _snapshot_codegen_cfunc(codegen)
    metadata = _snapshot_codegen_inertia_metadata_8616(codegen)
    assert _restore_codegen_cfunc(codegen, snapshot)
    _restore_codegen_inertia_metadata_8616(codegen, metadata)
    snapshot.statements.statements.clear()
    _restore_codegen_inertia_metadata_8616(codegen, metadata)
    assert codegen._inertia_callsite_summaries == {}


def test_wrong_root_does_not_rebind_old_metadata():
    _, codegen, _ = _surface()
    codegen.cfunc.codegen = codegen
    call = CFunctionCall("unresolved", None, [], codegen=codegen)
    codegen.cfunc.statements.statements = [call]
    codegen._inertia_callsite_summaries = {id(call): _summary()}
    snapshot = _snapshot_codegen_cfunc(codegen)
    metadata = _snapshot_codegen_inertia_metadata_8616(codegen)
    assert _restore_codegen_cfunc(codegen, snapshot)
    _restore_codegen_inertia_metadata_8616(codegen, metadata)
    second = _snapshot_codegen_cfunc(codegen)
    second_metadata = _snapshot_codegen_inertia_metadata_8616(codegen)
    assert _restore_codegen_cfunc(codegen, second)
    _restore_codegen_inertia_metadata_8616(codegen, second_metadata)
    live_call = second.statements.statements[0]
    assert codegen._inertia_callsite_summaries == {id(live_call): _summary()}
    assert not any("rollback_call" in key for key in second.statements.tags)
    _restore_codegen_inertia_metadata_8616(codegen, metadata)
    assert id(live_call) not in codegen._inertia_callsite_summaries


def _label_surface(*, registered=True):
    _, codegen, _ = _surface()
    prototype = SimTypeFunction([], SimTypeChar()).with_arch(codegen.project.arch)
    assert isinstance(prototype, SimTypeFunction)
    key = (0x22B0, 1)
    tags = {"ins_addr": key[0], "block_idx": key[1]}
    label = CLabel("shared", codegen=codegen, tags=tags)
    jump = CGoto(*key, codegen=codegen)
    statements = CStatements([jump, label], codegen=codegen)
    codegen.cfunc = CFunction(0x22AA, "sample", prototype, [], statements, {}, SimpleNamespace(), codegen=codegen)
    codegen.map_addr_to_label = {key: label if registered else CLabel("other", codegen=codegen, tags=tags)}
    return codegen, key, label


def test_validation_copy_rebinds_registered_goto_to_the_cloned_label():
    codegen, key, original = _label_surface()
    clone = _clone_codegen_for_validation_summary_8616(codegen)
    jump, label = clone.cfunc.statements.statements
    assert label is not original
    assert jump.codegen is clone
    assert clone.map_addr_to_label[key] is label
    assert codegen.map_addr_to_label[key] is original


def test_rollback_reinstates_only_proven_label_bindings():
    codegen, key, original = _label_surface()
    snapshot = _snapshot_codegen_cfunc(codegen)
    assert codegen.map_addr_to_label[key] is original
    codegen.map_addr_to_label.clear()
    assert _restore_codegen_cfunc(codegen, snapshot)
    jump, label = codegen.cfunc.statements.statements
    assert label is not original
    assert jump.codegen is codegen
    assert codegen.map_addr_to_label[key] is label


def test_validation_copy_never_binds_a_different_label_with_equal_coordinates():
    codegen, key, _original = _label_surface(registered=False)
    clone = _clone_codegen_for_validation_summary_8616(codegen)
    assert clone.map_addr_to_label.get(key) is not clone.cfunc.statements.statements[1]
    snapshot = _snapshot_codegen_cfunc(codegen)
    assert _restore_codegen_cfunc(codegen, snapshot)
    assert codegen.map_addr_to_label.get(key) is not codegen.cfunc.statements.statements[1]
