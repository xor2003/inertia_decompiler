"""Helpers for tests that observe names of the split ``real_mode_linear`` lowering modules.

The facade ``inertia.lowering.real_mode_linear`` re-exports every former top-level
name of the monolith; the implementation lives in the ``real_mode_linear_*`` parts.
"""

from __future__ import annotations

import importlib
import pkgutil

import pytest

_FACADE_MODULE: str = "inertia.lowering.real_mode_linear"
_PART_PREFIX: str = "real_mode_linear_"


def real_mode_linear_modules() -> tuple[object, ...]:
    """Return the facade and every part module that implements it."""
    import inertia.lowering as lowering_package

    modules: list[object] = [importlib.import_module(_FACADE_MODULE)]
    package_name: str = lowering_package.__name__
    for info in iter(pkgutil.iter_modules(lowering_package.__path__, prefix=f"{package_name}.")):
        leaf: str = info.name.rsplit(".", 1)[-1]
        if leaf.startswith(_PART_PREFIX):
            modules.append(importlib.import_module(info.name))
    return tuple(modules)


def patch_real_mode_linear(monkeypatch: pytest.MonkeyPatch, name: str, value: object) -> None:
    """Bind ``name`` to ``value`` on the facade and on every part that holds it.

    A caller resolves ``name`` in the globals of its own part, so patching the
    facade alone no longer reaches it. Compiled ``ccall`` callees called inside
    their own part still bypass the patch, as they did inside the monolith.
    """
    patched: int = 0
    for module in real_mode_linear_modules():
        if hasattr(module, name):
            monkeypatch.setattr(module, name, value)
            patched += 1
    assert patched, f"{name} is bound by neither the facade nor a real_mode_linear part"
