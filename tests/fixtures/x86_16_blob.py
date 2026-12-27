"""Layer: tests.
Responsibility: construct raw x86-16 projects without importing the CLI or its test suite.
"""

import io

import angr

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.lift_86_16 import Lifter86_16  # noqa: F401


def project_from_bytes(code: bytes) -> angr.Project:
    """Load a raw 16-bit code fixture at its conventional entry address."""
    return angr.Project(
        io.BytesIO(code),
        main_opts={
            "backend": "blob",
            "arch": Arch86_16(),
            "base_addr": 0x1000,
            "entry_point": 0x1000,
        },
    )
