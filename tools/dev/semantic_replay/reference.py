"""Independent C control for the ADD/ADC carry pair.

Layer: Tooling/development harness.
Responsibility: compile one hand-written C reference of the documented ADD and
ADC rules once per source digest and run it for concrete inputs. The reference
shares nothing with the lifter, the IR importer, the symbolic encoder or the
Unicorn oracle; it exists to keep those four from agreeing on a shared error.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import pathlib
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from enum import StrEnum

from .bundle import AttemptBundle8616, ResultRecord8616
from .check import EXIT_INCOMPLETE, EXIT_SATISFIED


class CReferenceStatus8616(StrEnum):
    """Typed outcome of comparing one symbolic side with the hand-written C reference."""

    UNAVAILABLE = "unavailable"
    AGREED = "agreed"
    MISMATCH = "mismatch"
    ERROR = "error"


C_CONTROL_UNAVAILABLE: CReferenceStatus8616 = CReferenceStatus8616.UNAVAILABLE
C_CONTROL_AGREED: CReferenceStatus8616 = CReferenceStatus8616.AGREED
C_CONTROL_MISMATCH: CReferenceStatus8616 = CReferenceStatus8616.MISMATCH
C_CONTROL_ERROR: CReferenceStatus8616 = CReferenceStatus8616.ERROR
_COMPILER_FLAGS_8616: tuple[str, ...] = ("-std=c99", "-O0", "-Wall", "-Wextra", "-Werror")
_CARRY_BIT_8616: int = 1

_C_CONTROL_SOURCE_8616: str = r"""
#include <stdio.h>
#include <stdlib.h>

/* ADD AX,BX then ADC DX,CX on 16-bit registers, written from the x86 rules. */
int main(int argc, char **argv) {
    unsigned long low, high;
    unsigned short ax, bx, cx, dx;
    unsigned carry;
    if (argc != 5) {
        return 2;
    }
    ax = (unsigned short)strtoul(argv[1], NULL, 16);
    bx = (unsigned short)strtoul(argv[2], NULL, 16);
    cx = (unsigned short)strtoul(argv[3], NULL, 16);
    dx = (unsigned short)strtoul(argv[4], NULL, 16);
    low = (unsigned long)ax + (unsigned long)bx;
    ax = (unsigned short)low;
    carry = (unsigned)(low >> 16);
    high = (unsigned long)dx + (unsigned long)cx + (unsigned long)carry;
    dx = (unsigned short)high;
    carry = (unsigned)(high >> 16);
    printf("%04x %04x %u\n", (unsigned)ax, (unsigned)dx, carry);
    return 0;
}
"""


def compiler_available_8616() -> bool:
    """Return whether a host C compiler is on the path."""
    return shutil.which("cc") is not None


def _executable_8616(cache: pathlib.Path) -> pathlib.Path | None:
    """Compile the reference once per source digest; retain the build log on failure."""
    compiler = shutil.which("cc")
    if compiler is None:
        return None
    digest = hashlib.sha256(_C_CONTROL_SOURCE_8616.encode()).hexdigest()[:16]
    executable = cache / f"adc16_control_{digest}"
    if executable.exists():
        return executable
    cache.mkdir(parents=True, exist_ok=True)
    source = cache / f"adc16_control_{digest}.c"
    source.write_text(_C_CONTROL_SOURCE_8616, encoding="utf-8")
    completed = subprocess.run(
        [compiler, *_COMPILER_FLAGS_8616, "-o", str(executable), str(source)],
        capture_output=True, text=True, check=False, timeout=120,
    )
    (cache / f"adc16_control_{digest}.build.log").write_text(completed.stdout + completed.stderr, encoding="utf-8")
    return executable if completed.returncode == 0 else None


def c_control_8616(witness: dict[str, int]) -> tuple[CReferenceStatus8616, dict[str, int], str]:
    """Run the compiled reference for one witness; never weaken flags to obtain a sample."""
    cache = pathlib.Path(tempfile.gettempdir()) / "inertia-semantic-replay-c-control"
    executable = _executable_8616(cache)
    if executable is None:
        return CReferenceStatus8616.UNAVAILABLE, {}, "host C compiler unavailable or rejected the reference"
    arguments = [f"{witness[name] & 0xFFFF:04x}" for name in ("ax", "bx", "cx", "dx")]
    completed = subprocess.run([str(executable), *arguments], capture_output=True, text=True, check=False, timeout=30)
    if completed.returncode != 0:
        return CReferenceStatus8616.ERROR, {}, f"reference exited {completed.returncode}: {completed.stderr.strip()}"
    ax, dx, carry = completed.stdout.split()
    return CReferenceStatus8616.AGREED, {"ax": int(ax, 16), "dx": int(dx, 16), "carry": int(carry)}, ""


def compare_with_c_control_8616(witness: dict[str, int], predicted: dict[str, int]) -> tuple[CReferenceStatus8616, dict[str, int], str]:
    """Compare one symbolic side with the reference on the observations the reference exposes."""
    status, reference, detail = c_control_8616(witness)
    if status is not CReferenceStatus8616.AGREED:
        return status, reference, detail
    expected = {"ax": predicted["ax"], "dx": predicted["dx"], "carry": predicted["flags"] & _CARRY_BIT_8616}
    return (CReferenceStatus8616.AGREED if reference == expected else CReferenceStatus8616.MISMATCH), reference, ""


def c_reference_result_8616(parent: AttemptBundle8616, status: CReferenceStatus8616, reference: Mapping[str, int], detail: str, *, milliseconds: float) -> ResultRecord8616:
    """Return the result record of one C reference observation derived from its parent attempt."""
    agreed = status is CReferenceStatus8616.AGREED
    code = EXIT_SATISFIED if agreed else EXIT_INCOMPLETE
    return dataclasses.replace(
        parent.result, mode="c_reference", acceptance_exit=code, controls_satisfied=agreed, process_exit=code,
        timing=(("c_reference_ms", milliseconds),), cache_decisions=(),
        details=(
            *parent.result.details, ("observed_attempt", parent.manifest.attempt), ("oracle", "hand-written-c-reference"),
            ("c_status", status.value), ("c_reference", json.dumps(reference, sort_keys=True)), ("c_detail", detail),
        ),
    )
