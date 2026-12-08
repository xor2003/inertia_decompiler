"""A proven SS load must be visited in every covered expression position."""

import importlib.machinery
import importlib.util
import sys
from pathlib import Path

import pytest
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable

import inertia.lowering
import inertia.lowering.real_mode_linear as real_mode_linear
from inertia.lowering.real_mode_linear import lower_stable_ss_linear_stack_dereferences_8616
from tests.lowering.test_x86_16_segmented_runtime_lowering import _project


def _load_stack_cvars_source_lane():
    """Load the ``real_mode_linear_stack_cvars`` part as interpreted source for instrumentation.

    The installed extension resolves first in a normal import and its
    same-part ``ccall`` calls bypass module-attribute patching, so an
    instrumented observer requires a genuinely interpreted module object.
    ``_ensure_stack_cvar_has_identifier_8616`` and its imported
    ``_preferred_stack_object_name_8616`` binding live in this part of the
    split ``real_mode_linear`` module.
    Loading under a private name keeps the canonical module (and its
    native consumers) untouched; ``__package__`` stays ``inertia.lowering``
    so relative imports work.
    """
    path = Path(inertia.lowering.__file__).resolve().parent / "real_mode_linear_stack_cvars.py"
    name = "inertia.lowering._rml_stack_cvars_source_lane_8616"
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_file_location(name, path, loader=loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        loader.exec_module(module)
    finally:
        sys.modules.pop(name, None)
    return module


@pytest.mark.parametrize("unified", [False, True])
@pytest.mark.parametrize("existing_name", [None, "existing"])
def test_stack_identifier_updates_native_storage_not_read_only_cvar_name(unified, existing_name):
    """A missing/invalid stack name publishes the real policy name to storage.

    ``CVariable.name`` is read-only and derives from the backing
    ``SimStackVariable`` (and its unified variable), so the contract is
    observed on the storage objects themselves. The expected name is the
    real ``_preferred_stack_object_name_8616`` result for this fixture,
    called directly — a reachable public call on compiled and interpreted
    backends alike, never a module-attribute mock a compiled intra-module
    call would silently bypass.
    """
    _project_instance, codegen = _project()
    variable = SimStackVariable(2, 2, base="bp", name=existing_name, region=0x4010)
    owner = c.CVariable(variable, variable_type=SimTypeShort(False), codegen=codegen)
    if unified:
        owner.unified_variable = SimStackVariable(2, 2, base="bp", name=existing_name, region=0x4010)
    real_mode_linear._ensure_stack_cvar_has_identifier_8616(codegen, owner, 4)
    expected = existing_name or real_mode_linear._preferred_stack_object_name_8616(
        4,
        codegen=codegen,
        byte_size=2,
        known_bindings=real_mode_linear._stack_bindings_from_codegen_8616(codegen),
    )
    assert variable.name == expected
    assert owner.name == expected
    if unified:
        assert owner.unified_variable.name == expected


@pytest.mark.parametrize("unified", [False, True])
@pytest.mark.parametrize("existing_name", [None, "existing"])
def test_stack_identifier_controlled_preference_source_lane(monkeypatch, unified, existing_name):
    """A controlled preference reaches the helper on the interpreted lane.

    The installed extension's same-part ``ccall`` bypasses
    ``monkeypatch`` on ``_preferred_stack_object_name_8616`` — sentinel
    probes observe zero calls while the real policy still publishes its
    name — so the controlled-preference check runs on an explicitly
    interpreted module with ``SourceFileLoader`` proof before any count is
    trusted. The counter also proves the valid-identifier early return:
    an existing valid name must not consult the preference helper.
    """
    lane = _load_stack_cvars_source_lane()
    assert type(lane.__loader__) is importlib.machinery.SourceFileLoader, (
        f"instrumented lane resolved to {type(lane.__loader__).__name__}; "
        "observations would be unverifiable"
    )
    _project_instance, codegen = _project()
    variable = SimStackVariable(2, 2, base="bp", name=existing_name, region=0x4010)
    owner = c.CVariable(variable, variable_type=SimTypeShort(False), codegen=codegen)
    if unified:
        owner.unified_variable = SimStackVariable(2, 2, base="bp", name=existing_name, region=0x4010)
    calls = []

    def controlled(*_args, **_kwargs):
        calls.append(1)
        return "arg_4"

    monkeypatch.setattr(lane, "_preferred_stack_object_name_8616", controlled)
    lane._ensure_stack_cvar_has_identifier_8616(codegen, owner, 4)
    expected = existing_name or "arg_4"
    assert variable.name == expected
    assert owner.name == expected
    if unified:
        assert owner.unified_variable.name == expected
    assert len(calls) == (0 if existing_name else 1), (
        f"preference helper observed {len(calls)} calls"
    )


@pytest.mark.parametrize("position", [
    "return", "expression", "call-argument", "switch-selector", "switch-case", "switch-default",
    "while-condition", "for-condition", "for-initializer", "for-iterator",
])
def test_ss_load_traversal_contract(position):
    project, codegen = _project()
    word = SimTypeShort(False)
    variable = SimStackVariable(-2, 2, base="bp", name="local_2", region=0x4010)
    owner = c.CVariable(variable, variable_type=word, codegen=codegen)
    codegen.cfunc.variables_in_use[variable] = owner

    def register(name):
        return c.CVariable(
            SimRegisterVariable(project.arch.registers[name][0], 2, name=name),
            variable_type=word, codegen=codegen,
        )

    linear = c.CBinaryOp(
        "Add",
        c.CBinaryOp("Shl", register("ss"), c.CConstant(4, word, codegen=codegen), codegen=codegen),
        c.CBinaryOp("Sub", register("bp"), c.CConstant(2, word, codegen=codegen), codegen=codegen),
        codegen=codegen,
    )
    load = c.CUnaryOp("Dereference", linear, codegen=codegen)
    body = c.CStatements([], codegen=codegen)
    switch_body = c.CStatements([c.CExpressionStatement(load, codegen=codegen)], codegen=codegen)
    containers = {
        "return": (c.CReturn(load, codegen=codegen), "retval"),
        "expression": (c.CExpressionStatement(load, codegen=codegen), "expr"),
        "call-argument": (c.CFunctionCall("callee", None, [load], codegen=codegen), "args"),
        "switch-selector": (c.CSwitchCase(load, {}, None, codegen=codegen), "switch"),
        "switch-case": (c.CSwitchCase(c.CConstant(0, word, codegen=codegen), {0: switch_body}, None, codegen=codegen), "cases"),
        "switch-default": (c.CSwitchCase(c.CConstant(0, word, codegen=codegen), {}, switch_body, codegen=codegen), "default"),
        "while-condition": (c.CWhileLoop(load, body, codegen=codegen), "condition"),
        "for-condition": (c.CForLoop(None, load, None, body, codegen=codegen), "condition"),
        "for-initializer": (c.CForLoop(load, None, None, body, codegen=codegen), "initializer"),
        "for-iterator": (c.CForLoop(None, None, load, body, codegen=codegen), "iterator"),
    }
    container, field = containers[position]
    codegen.cfunc.statements.statements.append(container)
    lower_stable_ss_linear_stack_dereferences_8616(codegen, project=project)
    result = getattr(container, field)
    if position == "switch-case":
        result = result[0].statements[0].expr
    elif position == "switch-default":
        result = result.statements[0].expr
    assert (result[0] if isinstance(result, list) else result) is owner
