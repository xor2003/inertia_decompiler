"""Opt in only tests that intercept calls within one Cython compilation unit."""

from types import ModuleType

import pytest

from tests.ir.source_module import install_call_spies, install_source_module


@pytest.fixture
def invocation_owner(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """Expose only the invocation internals for isolated resource controls."""
    return install_source_module(monkeypatch, "inertia.ir.real16_invocation_domain")


@pytest.fixture
def invocation_spies(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the consumer and declared-entry fixture on the same call chain."""
    from tests.ir import test_declared_function_entry_domain

    install_call_spies(monkeypatch, request.module, test_declared_function_entry_domain)


@pytest.fixture
def prefix_spies(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Rebind shared prefix constructors before installing a census observer."""
    from tests.ir import test_fused_caller_prefix, test_real16_prefix_capture_core

    install_call_spies(monkeypatch, request.module, test_real16_prefix_capture_core, test_fused_caller_prefix)


@pytest.fixture
def advised_prefix_spies(prefix_spies: None, monkeypatch: pytest.MonkeyPatch) -> None:
    """Apply the original high-advice policy to the newly loaded census owner."""
    from tests.ir.test_real16_prefix_capture_core import _install_high_capture_advice

    _install_high_capture_advice(monkeypatch)
