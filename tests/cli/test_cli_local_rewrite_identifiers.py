from __future__ import annotations

from types import SimpleNamespace

from angr.sim_variable import SimRegisterVariable

from inertia.cli.cli_local_rewrites import _dedupe_codegen_variable_names_8616


def _make_unique_identifier(name: str, used_names: set[str]) -> str:
    suffix = 2
    while f"{name}_{suffix}" in used_names:
        suffix += 1
    result = f"{name}_{suffix}"
    used_names.add(result)
    return result


def test_name_dedup_refuses_numeric_pseudo_identifiers() -> None:
    first = SimRegisterVariable(0, 2, name="255")
    second = SimRegisterVariable(2, 2, name="255")
    first_cvar = SimpleNamespace(name="255", unified_variable=None)
    second_cvar = SimpleNamespace(name="255", unified_variable=None)
    codegen = SimpleNamespace(
        cfunc=SimpleNamespace(
            arg_list=(),
            variables_in_use={first: first_cvar, second: second_cvar},
            unified_local_vars={},
            sort_local_vars=lambda: None,
        )
    )

    changed = _dedupe_codegen_variable_names_8616(
        codegen,
        make_unique_identifier=_make_unique_identifier,
    )

    assert not changed
    assert first.name == "255"
    assert second.name == "255"
    assert first_cvar.name == "255"
    assert second_cvar.name == "255"


def test_register_declaration_key_tracks_cloned_use_after_name_collision() -> None:
    """The declaration map may retain the manager key when the AST is cloned."""
    from angr.analyses.decompiler.structured_codegen.c import CVariable

    first = SimRegisterVariable(0, 2, name="ax", ident="ir_20")
    second = SimRegisterVariable(0, 2, name="ax", ident="ir_21")
    owner = SimRegisterVariable(0, 2, name="v27", ident="ir_21")
    clone = SimRegisterVariable(0, 2, name="ax", ident="ir_21")
    assert second == owner == clone and owner is not clone
    indices = iter(range(2))
    codegen = SimpleNamespace(next_ident=str, next_node_idx=indices.__next__)
    left = CVariable(first, codegen=codegen)
    right = CVariable(second, unified_variable=clone, codegen=codegen)
    cfunc = SimpleNamespace(
        arg_list=(), variables_in_use={first: left, second: right},
        unified_local_vars={first: {(left, None)}, owner: {(right, None)}},
    )
    codegen.cfunc = cfunc
    assert _dedupe_codegen_variable_names_8616(codegen, make_unique_identifier=_make_unique_identifier)
    assert left.name == first.name == "ax"
    assert right.name == second.name == clone.name == owner.name == "ax_2"
    assert not _dedupe_codegen_variable_names_8616(codegen, make_unique_identifier=_make_unique_identifier)
    from angr.analyses.decompiler.structured_codegen.c import CFunction
    from angr.sim_type import SimTypeShort

    refreshed = SimRegisterVariable(0, 2, name="v27", ident="ir_21")
    cfunc.variable_manager = SimpleNamespace(
        unified_variable=lambda var: refreshed if var is second else None,
        get_variable_type=lambda var: SimTypeShort(False),
    )
    assert _dedupe_codegen_variable_names_8616(codegen, make_unique_identifier=_make_unique_identifier)
    declarations = CFunction.get_unified_local_vars(cfunc)
    assert [key.name for key in declarations] == [left.name, right.name]
    assert not _dedupe_codegen_variable_names_8616(codegen, make_unique_identifier=_make_unique_identifier)
    foreign = SimRegisterVariable(0, 2, name="foreign", ident="ir_42")
    cfunc.variable_manager.unified_variable = lambda var: foreign
    assert not _dedupe_codegen_variable_names_8616(codegen, make_unique_identifier=_make_unique_identifier)
    assert foreign.name == "foreign"
