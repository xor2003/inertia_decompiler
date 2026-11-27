"""Layer: CLI tests.
Responsibility: declared function entries bound the caller corpus of the binary return-use census.
"""

from __future__ import annotations

import hashlib
import io

import angr
import pytest

from inertia.cli.cli_function_discovery import record_direct_target_caller_return_use_evidence_8616
from inertia.cli.mz_static_intake import MzStaticIntakeRequest8616
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.declared_function_entry import (
    DeclaredEntryMemory8616,
    DeclaredEntryReturn8616,
    DeclaredEntryReturnKind8616,
    DeclaredFunctionEntryAdmission8616,
    DeclaredFunctionEntrySpec8616,
    admit_declared_function_entry_8616,
)
from inertia.semantics.callsite_summary import CallerReturnUseVerdict8616

pytestmark = pytest.mark.decompiler

LOAD_SEGMENT = 0x100
BASE = LOAD_SEGMENT * 16
#: ``mov ax, 5; ret`` — a callee that returns a value.
CALLEE = bytes.fromhex("b80500c3")
CALLEE_START = BASE + 0x100
#: ``mov ax, 2; push ax; call callee; pop cx; xor ax, ax; ret`` — the caller
#: overwrites the result register before any read, so the callee result is unused.
CALLER = bytes.fromhex("b8020050e8f9fe5931c0c3")
CALLER_START = BASE + 0x200
#: A second caller at another address: ``call callee; pop cx; add ax, 1; ret``
#: reads the result, and a plain ``ret`` never calls it.
OTHER_START = BASE + 0x300
USING_CALLER = bytes.fromhex("b8020050e8f9fd5983c001c3")
RET = b"\xc3"


def _admission(source: bytes, module: bytes, digest: str, start: int, code: bytes, returns_to: int) -> object:
    """Declare one function entry over its exact extent with a near-return frame."""
    return admit_declared_function_entry_8616(
        DeclaredFunctionEntrySpec8616(
            version=1, source_sha256=hashlib.sha256(source).hexdigest(),
            relocated_sha256=hashlib.sha256(module).hexdigest(),
            load_segment=LOAD_SEGMENT, entry_segment=LOAD_SEGMENT, entry_offset=start - BASE,
            range_start=start, range_end=start + len(code),
            native_sha256=hashlib.sha256(code).hexdigest(), environment_sha256=digest,
            use_environment_memory=False, registers=(("ss", 0x200), ("sp", 0x80)),
            memory=(DeclaredEntryMemory8616(0x2080, returns_to.to_bytes(2, "little")),),
            return_boundary=DeclaredEntryReturn8616(DeclaredEntryReturnKind8616.NEAR, LOAD_SEGMENT, returns_to),
        ),
        source=source, loaded_module=module, environment_sha256=digest,
    )


def _world(*, declared: bool = True, other: bytes = RET) -> object:
    """Build a blob project over an MZ image whose entry precedes its application code."""
    image = bytearray(0x400)
    image[0x20:0x24] = bytes.fromhex("b80100c3")  # the program entry: a CRT-like stub
    image[0x100:0x100 + len(CALLEE)] = CALLEE
    image[0x200:0x200 + len(CALLER)] = CALLER
    image[0x300:0x300 + len(other)] = other
    header = bytearray(32)
    header[:2] = b"MZ"
    for offset, value in ((2, (32 + len(image)) % 512), (4, (32 + len(image) + 511) // 512),
                          (8, 2), (10, 0x10), (12, 0x200), (14, 0x100), (16, 0x100), (24, 0x1C)):
        header[offset:offset + 2] = value.to_bytes(2, "little")
    source = bytes(header + image)
    module = source[32:]
    digest = "0" * 64
    project = angr.Project(io.BytesIO(module), main_opts={
        "backend": "blob", "arch": Arch86_16(), "base_addr": BASE, "entry_point": BASE + 0x20,
    }, auto_load_libs=False)
    if declared:
        project._inertia_mz_static_invocation_request_8616 = MzStaticIntakeRequest8616(
            source=source,
            function_entries=(
                _admission(source, module, digest, CALLEE_START, CALLEE, CALLER_START + 7),
                _admission(source, module, digest, CALLER_START, CALLER, BASE + 0x400),
                _admission(source, module, digest, OTHER_START, other, BASE + 0x400),
            ),
        )
    return project


def test_declared_entries_bound_the_caller_corpus() -> None:
    """Without a startup-bounded catalog, declared extents frame the binary census."""
    evidence = record_direct_target_caller_return_use_evidence_8616(_world(), CALLEE_START)
    assert evidence is not None
    assert evidence.verdict is CallerReturnUseVerdict8616.UNUSED
    assert evidence.callsite_addrs == (CALLER_START + 4,)
    assert evidence.failure_count == 0


def test_a_caller_that_reads_the_result_marks_it_used() -> None:
    """The same corpus reports a used result when any caller reads the register."""
    evidence = record_direct_target_caller_return_use_evidence_8616(
        _world(other=USING_CALLER), CALLEE_START,
    )
    assert evidence is not None
    assert evidence.verdict is CallerReturnUseVerdict8616.USED
    assert evidence.used_callsite_count == 1


def test_without_declared_entries_there_is_no_corpus() -> None:
    """No startup-bounded catalog and no declaration leaves the census unproved."""
    assert record_direct_target_caller_return_use_evidence_8616(_world(declared=False), CALLEE_START) is None


def test_foreign_entries_frame_no_corpus() -> None:
    """A request carrying anything but declared admissions bounds nothing."""
    project = _world()
    request = project._inertia_mz_static_invocation_request_8616
    assert all(type(entry) is DeclaredFunctionEntryAdmission8616 for entry in request.function_entries)
    project._inertia_mz_static_invocation_request_8616 = MzStaticIntakeRequest8616(
        source=request.source, function_entries=(object(),),
    )
    assert record_direct_target_caller_return_use_evidence_8616(project, CALLEE_START) is None
