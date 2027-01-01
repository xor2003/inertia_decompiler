"""Load the IR source implementation for tests with internal call spies."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pytest


def load_source_module(name: str) -> ModuleType:
    """Load the pure-Python twin of a compiled module for patch fidelity.

    These tests monkeypatch same-module ``@cython.ccall`` internals. Compiled
    modules dispatch those calls through direct C entries that never consult
    the module namespace, so the doubles below must exercise the source
    module, where attribute patching reaches every internal call site.
    """
    path = Path(__file__).resolve().parents[2].joinpath(*name.split(".")).with_suffix(".py")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), vars(module))
    return module


def install_source_module(patch: pytest.MonkeyPatch, name: str) -> ModuleType:
    """Route local imports and package attributes through one spy-visible owner.

    The caller must bind any existing module aliases held by its tests and
    fixtures to the returned object. The patch context restores both lookup
    paths before unrelated tests run.
    """
    parent, attribute = name.rsplit(".", 1)
    module = load_source_module(name)
    if name == "inertia.ir.real16_invocation_domain":
        # Import lazy consumers before swapping their owner. Otherwise their
        # cached module aliases retain foreign enum identities after teardown.
        from inertia.ir import real16_comparison_loop8616, real16_nested_return, real16_service_loop8616

        # The boot consumer imports classes and factories by value. Load it
        # against the canonical domain even for a domain-only spy fixture.
        importlib.import_module("inertia.ir.real16_boot_return")
        importlib.import_module("inertia.ir.scoped_function_ir_view")

        for consumer in (real16_comparison_loop8616, real16_nested_return, real16_service_loop8616):
            patch.setattr(consumer, "domain", module)
    patch.setitem(sys.modules, name, module)
    patch.setattr(importlib.import_module(parent), attribute, module)
    return module



def install_call_spies(patch: pytest.MonkeyPatch, *consumers: ModuleType) -> None:
    """Route direct calls and fixture imports through matching Python owners."""
    for name in (
        "inertia.ir.real16_invocation_domain",
        "inertia.semantics.direct_near_call_target_binding",
        "inertia.ir.entry_domain_call_preservation",
        "inertia.ir.real16_boot_return",
    ):
        original = importlib.import_module(name)
        source = install_source_module(patch, name)
        for consumer in consumers:
            for alias, value in tuple(vars(consumer).items()):
                if value is original:
                    patch.setattr(consumer, alias, source)
                elif (
                    callable(value)
                    and not alias.startswith("__")
                    and vars(original).get(alias) is value
                    and alias in vars(source)
                ):
                    patch.setattr(consumer, alias, vars(source)[alias])



def install_snapshot_spies(patch: pytest.MonkeyPatch, consumer: ModuleType) -> ModuleType:
    """Load matching Python owners for hooks on otherwise immutable Cython methods."""
    memory = install_source_module(patch, "inertia.ir.real16_path_memory8616")
    edge = install_source_module(patch, "inertia.ir.real16_edge_feasibility8616")
    domain = install_source_module(patch, "inertia.ir.real16_invocation_domain")
    for alias, module in (("path_memory", memory), ("PathMemory8616", memory.PathMemory8616),
                          ("edge", edge), ("domain", domain)):
        if alias in vars(consumer):
            patch.setattr(consumer, alias, module)
    return domain
