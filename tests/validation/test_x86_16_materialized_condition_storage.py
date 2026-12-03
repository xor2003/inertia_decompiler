from types import SimpleNamespace

from angr.analyses.decompiler.structured_codegen.c import (
    CBinaryOp,
    CConstant,
    CIfElse,
    CStatements,
    CStructField,
    CVariable,
    CVariableField,
)
from angr.sim_type import SimStruct, SimTypeArray, SimTypeChar, SimTypePointer, SimTypeShort
from angr.sim_variable import SimStackVariable
from archinfo import ArchX86

from inertia.lowering.stack_lowering_impl import _canonicalize_stack_cvar_expr
from inertia.lowering.stack_variable_coordinates import record_stack_variable_coordinate_projection_8616
from inertia.validation.validation_materialized_condition_storage import (
    ConditionStackStorageView8616,
    MaterializedConditionStorageIntegrityStatus8616,
    MaterializedConditionStorageSurface8616,
    capture_materialized_condition_storage_surface_8616,
    compare_materialized_condition_storage_surfaces_8616,
    record_materialized_condition_storage_failure_8616,
)


class _Codegen:
    def __init__(self) -> None:
        self._next_index = 0
        self.cstyle_null_cmp = False
        self.cfunc: object | None = None
        self.project = SimpleNamespace(arch=ArchX86())

    def next_idx(self, _kind: str) -> int:
        index = self._next_index
        self._next_index += 1
        return index

    def next_node_idx(self) -> int:
        return self.next_idx("")

    def next_ident(self, name: str) -> str:
        return name


def _condition_codegen(
    *, offset: int, name: str, materialized: bool = True, size: int = 2
) -> _Codegen:
    codegen = _Codegen()
    variable_type = SimTypeShort(False) if size == 2 else SimTypeChar(False)
    variable = CVariable(
        SimStackVariable(offset, size, base="bp", name=name),
        variable_type=variable_type,
        codegen=codegen,
    )
    condition = CBinaryOp(
        "CmpNE",
        variable,
        CConstant(0, variable_type, codegen=codegen),
        codegen=codegen,
        tags={
            "ins_addr": 0x1234,
            "vex_block_addr": 0x1230,
            "inertia_structuring_condition_cfg_materialized_8616": materialized,
        },
    )
    root = CStatements(
        [
            CIfElse(
                [(condition, CStatements([], codegen=codegen))],
                else_node=None,
                cstyle_ifs=True,
                codegen=codegen,
            )
        ],
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(statements=root)
    return codegen


def test_materialized_condition_storage_ignores_names_but_detects_argument_redirect() -> None:
    before = capture_materialized_condition_storage_surface_8616(
        _condition_codegen(offset=2, name="which")
    )
    renamed = capture_materialized_condition_storage_surface_8616(
        _condition_codegen(offset=2, name="renamed")
    )
    redirected = capture_materialized_condition_storage_surface_8616(
        _condition_codegen(offset=4, name="value")
    )

    assert before == renamed
    assert before != redirected
    assert compare_materialized_condition_storage_surfaces_8616(
        before,
        renamed,
    ).status is MaterializedConditionStorageIntegrityStatus8616.STABLE
    drift = compare_materialized_condition_storage_surfaces_8616(before, redirected)
    assert drift.status is MaterializedConditionStorageIntegrityStatus8616.DRIFTED
    assert drift.drifted is True
    codegen = SimpleNamespace()
    assert record_materialized_condition_storage_failure_8616(codegen, drift) is True
    assert codegen._inertia_postprocess_validation_failed is True
    assert codegen._inertia_postprocess_validation_failure_pass == "materialized_condition_storage_integrity"
    assert "offset=2" in codegen._inertia_postprocess_validation_failure_error
    assert "offset=4" in codegen._inertia_postprocess_validation_failure_error


def _field_condition_codegen(*, base_offset: int, field_offset: int, var_is_ptr: bool = False) -> _Codegen:
    """A CFG-materialized condition on one word field of a four-byte BP-local struct."""
    codegen = _Codegen()
    word_type = SimTypeShort(False)
    struct_type = SimStruct({"field_0": word_type, "field_2": word_type})
    base = CVariable(
        SimStackVariable(base_offset, 4, base="bp", name="local_e"),
        variable_type=SimTypePointer(struct_type) if var_is_ptr else struct_type,
        codegen=codegen,
    )
    field = CVariableField(
        base,
        CStructField(struct_type, field_offset, f"field_{field_offset}", codegen=codegen),
        var_is_ptr=var_is_ptr,
        codegen=codegen,
    )
    condition = CBinaryOp(
        "CmpEQ",
        field,
        CConstant(564, word_type, codegen=codegen),
        codegen=codegen,
        tags={
            "ins_addr": 0x1234,
            "vex_block_addr": 0x1230,
            "inertia_structuring_condition_cfg_materialized_8616": True,
        },
    )
    root = CStatements(
        [CIfElse([(condition, CStatements([], codegen=codegen))], else_node=None, cstyle_ifs=True, codegen=codegen)],
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(statements=root)
    return codegen


def test_a_field_of_a_frame_object_is_the_byte_range_it_occupies() -> None:
    """The tag slot a scalar compared and the same slot as ``field_2`` of its object are one storage."""
    tag_scalar = capture_materialized_condition_storage_surface_8616(
        _condition_codegen(offset=-14, name="local_c")
    )
    tag_field = capture_materialized_condition_storage_surface_8616(
        _field_condition_codegen(base_offset=-16, field_offset=2)
    )

    assert tag_field.entries[0].stack_views == (
        ConditionStackStorageView8616(base="bp", offset=-14, size=2),
    )
    assert tag_field == tag_scalar
    assert compare_materialized_condition_storage_surfaces_8616(tag_scalar, tag_field).drifted is False


def _object_byte_condition_codegen(
    *, base_raw_offset: int, base_machine_offset: int, field_offset: int
) -> _Codegen:
    """A CFG-materialized condition on one byte field of a six-byte call-addressed frame object.

    The base variable is alias-proven storage: angr holds its entry-SP coordinate and the
    coordinate owner projects it onto machine BP. The object grew around the proven slot.
    """
    codegen = _Codegen()
    byte_type = SimTypeChar(False)
    struct_type = SimStruct(
        {"field_0": byte_type, "padding_1": SimTypeArray(byte_type, 3), "field_4": byte_type, "field_5": byte_type},
        name="inertia_stack_object_6_0w1_4w1_5w1",
        pack=True,
    )
    base_variable = SimStackVariable(base_raw_offset, 1, base="bp", name="local_6")
    base = CVariable(base_variable, variable_type=byte_type, codegen=codegen)
    record_stack_variable_coordinate_projection_8616(
        codegen,
        variable=base_variable,
        cvar=base,
        bp_offset=base_machine_offset,
        entry_sp_offset=base_raw_offset,
        size=1,
    )
    base_variable.size = 6
    base.variable_type = struct_type
    field = CVariableField(
        base,
        CStructField(struct_type, field_offset, f"field_{field_offset}", codegen=codegen),
        var_is_ptr=False,
        codegen=codegen,
    )
    condition = CBinaryOp(
        "CmpEQ",
        field,
        CConstant(7, byte_type, codegen=codegen),
        codegen=codegen,
        tags={
            "ins_addr": 0x1234,
            "vex_block_addr": 0x1230,
            "inertia_structuring_condition_cfg_materialized_8616": True,
        },
    )
    root = CStatements(
        [CIfElse([(condition, CStatements([], codegen=codegen))], else_node=None, cstyle_ifs=True, codegen=codegen)],
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(statements=root)
    return codegen


def test_storage_identity_is_the_machine_bp_range_not_the_raw_coordinate() -> None:
    """A byte only a callee wrote is declared at its machine offset; the object around it is entry-SP storage.

    Both name ``bytes[6]`` (machine BP-2): the scalar through its own coordinate, the field through the
    projected base (machine BP-6) plus the field offset. The owner resolves them to one range.
    """
    field = capture_materialized_condition_storage_surface_8616(
        _object_byte_condition_codegen(base_raw_offset=-8, base_machine_offset=-6, field_offset=4)
    )
    scalar = capture_materialized_condition_storage_surface_8616(
        _condition_codegen(offset=-2, name="local_2", size=1)
    )

    assert field.entries[0].stack_views == (ConditionStackStorageView8616(base="bp", offset=-2, size=1),)
    assert compare_materialized_condition_storage_surfaces_8616(scalar, field).drifted is False


def test_a_condition_moved_to_another_field_of_the_object_still_drifts() -> None:
    word_field = capture_materialized_condition_storage_surface_8616(
        _field_condition_codegen(base_offset=-16, field_offset=0)
    )

    assert word_field.entries[0].stack_views == (
        ConditionStackStorageView8616(base="bp", offset=-16, size=2),
    )
    tag_scalar = capture_materialized_condition_storage_surface_8616(
        _condition_codegen(offset=-14, name="local_c")
    )
    assert compare_materialized_condition_storage_surfaces_8616(tag_scalar, word_field).drifted is True


def test_a_field_reached_through_a_pointer_variable_keeps_the_pointer_slot() -> None:
    """``arg->field`` reads the pointer's target, so only the pointer's own slot is stack storage here."""
    through_pointer = capture_materialized_condition_storage_surface_8616(
        _field_condition_codegen(base_offset=4, field_offset=2, var_is_ptr=True)
    )

    assert through_pointer.entries[0].stack_views == (
        ConditionStackStorageView8616(base="bp", offset=4, size=4),
    )


def test_materialized_condition_storage_reports_unobserved_without_structuring_marker() -> None:
    unobserved = capture_materialized_condition_storage_surface_8616(
        _condition_codegen(offset=2, name="which", materialized=False)
    )
    observed = capture_materialized_condition_storage_surface_8616(
        _condition_codegen(offset=4, name="value")
    )

    assert unobserved == MaterializedConditionStorageSurface8616(entries=())
    result = compare_materialized_condition_storage_surfaces_8616(unobserved, observed)
    assert result.status is MaterializedConditionStorageIntegrityStatus8616.UNOBSERVED
    assert result.drifted is False
    codegen = SimpleNamespace()
    assert record_materialized_condition_storage_failure_8616(codegen, result) is False
    assert vars(codegen) == {}


def test_stack_cvar_canonicalization_preserves_owned_condition_tags() -> None:
    codegen = _Codegen()
    variable_type = SimTypeShort(False)
    alias = CVariable(
        SimStackVariable(4, 2, base="bp", name="s_4"),
        variable_type=variable_type,
        codegen=codegen,
    )
    canonical = CVariable(
        SimStackVariable(4, 2, base="bp", name="arg_4"),
        variable_type=variable_type,
        codegen=codegen,
    )
    tags = {
        "ins_addr": 0x10126,
        "vex_block_addr": 0x10120,
        "inertia_structuring_condition_cfg_materialized_8616": True,
    }
    condition = CBinaryOp(
        "CmpLT",
        alias,
        CConstant(2, variable_type, codegen=codegen),
        codegen=codegen,
        tags=tags,
    )

    rewritten = _canonicalize_stack_cvar_expr(
        condition,
        codegen,
        unwrap_c_casts=lambda expression: expression,
        resolve_stack_cvar_at_offset=lambda *_args, **_kwargs: canonical,
    )

    assert isinstance(rewritten, CBinaryOp)
    assert rewritten.lhs is canonical
    assert dict(rewritten.tags.items()) == tags
    assert rewritten.tags is not condition.tags
