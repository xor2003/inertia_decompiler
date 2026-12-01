"""Layer: Types/Lowering tests.
Responsibility: a parameter-coordinated slot view the variable manager unified
with a frame spill renders its parameter name once renamed by coordinates, while
the spill views sharing that unified variable keep the unified local's name.
"""
from __future__ import annotations

from types import SimpleNamespace

from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CConstant,
    CStatements,
    CVariable,
)
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimStackVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.positive_bp_arguments import (
    _rename_body_slot_views_by_coordinates_8616,
    apply_authoritative_argument_names_to_render_8616,
)


class _Codegen:
    def __init__(self) -> None:
        self.project = SimpleNamespace(arch=Arch86_16())
        self.cstyle_null_cmp = False
        self.next_idx = lambda _name: 0
        self.next_node_idx = lambda: 0
        self.next_ident = lambda name: name
        self.stmt_comments = {}
        self.ins_comments = {}
        self.expr_comments = {}
        self.display_vvar_ids = False
        self.show_local_types = False
        self.show_casts = False
        self.use_compound_assignments = False
        self.const_formats = {}


def _variable(name: str, offset: int) -> SimStackVariable:
    return SimStackVariable(offset, 1, base="bp", name=name)


def _world(*, param_name: str, unified_on_param: bool):
    """One body reading a parameter slot the manager unified with a spill.

    The parameter byte sits at machine BP+4; the unified local is the spill at
    BP-6. The parameter occurrence's variable was already renamed by an earlier
    phase, but its unified view still carries the spill's discovery name.
    """
    codegen = _Codegen()
    unified = _variable("local_4", -6)
    param_occurrence = CVariable(
        _variable(param_name, 4),
        unified_variable=(unified if unified_on_param else None),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    spill_view = CVariable(
        _variable("local_4", -6),
        unified_variable=unified,
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    saved = CVariable(_variable("v8", -8), variable_type=SimTypeShort(False), codegen=codegen)
    read = CAssignment(
        saved,
        CConstant(1, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )
    spill_write = CAssignment(spill_view, param_occurrence, codegen=codegen)
    root = CStatements([read, spill_write], codegen=codegen)
    codegen.cfunc = SimpleNamespace(addr=0x225D, statements=root, arg_list=[])
    parameter = _variable("local", 4)
    renamed = {id(parameter): (parameter, "local")}
    return codegen, root, param_occurrence, spill_view, unified, renamed


def test_a_unified_parameter_occurrence_renders_its_parameter_name() -> None:
    """The BP+4 occurrence detaches from the unified spill view and renders ``local``."""
    _codegen, _root, occurrence, spill_view, unified, renamed = _world(
        param_name="local", unified_on_param=True,
    )

    changed = _rename_body_slot_views_by_coordinates_8616(_codegen, renamed)

    assert changed is True
    assert occurrence.unified_variable is None
    assert occurrence.name == "local"
    # The spill keeps the unified local: its views still render the spill name.
    assert spill_view.unified_variable is unified
    assert spill_view.name == "local_4"


def test_an_already_split_occurrence_changes_nothing() -> None:
    """A detached occurrence already named after its parameter is a no-op."""
    _codegen, _root, occurrence, _spill, _unified, renamed = _world(
        param_name="local", unified_on_param=False,
    )

    changed = _rename_body_slot_views_by_coordinates_8616(_codegen, renamed)

    assert changed is False
    assert occurrence.unified_variable is None and occurrence.name == "local"


def test_a_world_without_renamed_parameters_is_a_no_op() -> None:
    """No renamed variables means no coordinates: every view keeps its unified name."""
    _codegen, _root, occurrence, spill_view, unified, _renamed = _world(
        param_name="local", unified_on_param=True,
    )

    changed = _rename_body_slot_views_by_coordinates_8616(_codegen, {})

    assert changed is False
    assert occurrence.unified_variable is unified
    assert spill_view.unified_variable is unified


def _render_world():
    """One cfunc whose first argument's discovery name collides with a spill local.

    The argument variable at machine BP+4 is named ``local_4`` — the same
    rendered name as the declared frame local at BP-6 — so the body's parameter
    reads would bind to the uninitialized local unless the argument is renamed.
    """
    codegen = _Codegen()
    parameter_variable = _variable("local_4", 4)
    parameter = CVariable(
        parameter_variable, variable_type=SimTypeShort(False), codegen=codegen,
    )
    occurrence = CVariable(
        parameter_variable,
        unified_variable=_variable("local_4", -6),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    saved = CVariable(_variable("v8", -8), variable_type=SimTypeShort(False), codegen=codegen)
    root = CStatements(
        [CAssignment(saved, occurrence, codegen=codegen)], codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        addr=0x225D,
        statements=root,
        arg_list=[parameter],
        unified_local_vars={_variable("local_4", -6): set()},
        variables_in_use={},
    )
    return codegen, root, occurrence, parameter


def test_a_colliding_argument_name_is_resolved_before_the_render() -> None:
    """The argument renders a name no declared local holds; its body occurrence follows."""
    codegen, _root, occurrence, parameter = _render_world()

    changed = apply_authoritative_argument_names_to_render_8616(codegen, None)

    assert changed is True
    assert parameter.name == "local"
    # The parameter occurrence splits from the unified spill view and renders
    # the argument's resolved name.
    assert occurrence.unified_variable is None
    assert occurrence.name == "local"


def test_a_free_argument_name_stays_its_own() -> None:
    """Without a collision the argument keeps its name; a unified body view still splits."""
    codegen, _root, occurrence, parameter = _render_world()
    parameter.variable = _variable("local_9", 4)
    occurrence.variable = parameter.variable

    changed = apply_authoritative_argument_names_to_render_8616(codegen, None)

    assert changed is True
    assert parameter.name == "local_9"
    assert occurrence.unified_variable is None
    assert occurrence.name == "local_9"
