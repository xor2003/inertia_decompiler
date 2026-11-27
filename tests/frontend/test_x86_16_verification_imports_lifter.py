"""Layer: frontend tests.
Responsibility: the hardware verifiers register the x86-16 lifter by their own import.
"""
from __future__ import annotations

import subprocess
import sys

import pytest

pytestmark = pytest.mark.decompiler

_CHECK = (
    "import sys; import inertia.frontend.x86_16.verification_80386; "
    "assert 'inertia.frontend.x86_16.lift_86_16' in sys.modules, 'verifier imported without the lifter'"
)


@pytest.mark.parametrize("module", ["inertia.frontend.x86_16.verification_80286", "inertia.frontend.x86_16.verification_80386"])
def test_importing_a_verifier_registers_the_lifter(module: str) -> None:
    """Without the lifter, pyvex lifts the hardware cases with its stock x86 lifter.

    The result then depends on which module happened to import the lifter
    first (collection order, worker distribution): the verifier must not.
    """
    completed = subprocess.run(
        [sys.executable, "-c", f"import sys; import {module}; assert 'inertia.frontend.x86_16.lift_86_16' in sys.modules"],
        capture_output=True, text=True, timeout=120,
    )
    assert completed.returncode == 0, completed.stderr[-600:]
