"""Persist original-program evidence before potentially long decompilation.

Layer: Tooling/gates.
Responsibility: retain completed compiler/emulator observations on timeout.
This checkpoint never claims generated-C validation or behavioral equivalence.
"""

from __future__ import annotations

import errno
import json
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path

from inertia.frontend.real16_device_info_response8616 import DeviceInfoPolicy, DeviceInformation
from tools.compiler_toolchain.compiler_coverage_provenance import input_fingerprint
from tools.compiler_toolchain.msc6_memory_model import MSCMemoryModel
from tools.dosunit.runtime.real16_program_device_info import device_info_policy_document


@dataclass(frozen=True)
class KvikdosLaunch:
    """Identify the pinned host runner, mounted guest bytes and actual launch arguments."""

    runner_sha256: str
    image_sha256: str
    argv: tuple[str, ...]
    standard_stream_types: tuple[int | None, int, int]

    def initial_device_policy(self) -> DeviceInfoPolicy | None:
        """Project startup handle answers for the measured kvikdos runner.

        Its get_linux_fd maps AUX to stderr and PRN to stdout. Its 4400h
        handler classifies the underlying descriptor with fstat. A missing
        stream measurement supplies no answer for that stream or its aliases.
        """
        if self.runner_sha256 != "a720efdd4f12496413da611f748e57a13c12155dd8b3059983536ac096674942":
            return None
        stdin, stdout, stderr = self.standard_stream_types
        known_types = {stat.S_IFCHR, stat.S_IFIFO, stat.S_IFREG, stat.S_IFSOCK,
                       stat.S_IFBLK, stat.S_IFDIR}
        handles = tuple(
            DeviceInformation(handle, 0x80A0 if mode == stat.S_IFCHR else 0x8002)
            for handle, mode in enumerate((stdin, stdout, stderr, stderr, stdout))
            if mode in known_types
        )
        return DeviceInfoPolicy(handles) if handles else None


@contextmanager
def bound_kvikdos_stdin() -> Iterator[tuple[int | None, int | None]]:
    """Hold a duplicate of inherited stdin and report its POSIX file type.

    A closed or close-on-exec descriptor supplies no input binding. Leave
    normal subprocess inheritance in effect and record that type as unknown.
    """
    try:
        descriptor = os.dup(0) if os.get_inheritable(0) else None
    except OSError as error:
        if error.errno != errno.EBADF:
            raise
        descriptor = None
    if descriptor is None:
        yield None, None
        return
    try:
        yield descriptor, stat.S_IFMT(os.fstat(descriptor).st_mode)
    finally:
        os.close(descriptor)


def record_original_execution(
    source: Path, *, memory_model: MSCMemoryModel, build_ok: bool,
    expected_exit_code: int, returncode: int | None, stdout: str, stderr: str,
    compile_output: tuple[str, str], link_output: tuple[str, str],
    expected_stdout_contains: str | None = None,
    build_artifacts: dict[str, Path] | None = None,
    launch: KvikdosLaunch | None = None,
) -> Path:
    """Write original observations without waiting for a decompiler result.

    ``build_artifacts`` maps role names (``exe``, ``obj``, ``map``, ``cod``)
    to the files this same build produced; each existing file is hashed
    here, at build time, so later coverage-scope provenance can bind those
    exact bytes rather than inferring same-build from file proximity.
    Artifacts absent at this point are simply not recorded — a missing
    entry is typed unavailability, not failure.
    """
    stdout_ok = expected_stdout_contains is None or expected_stdout_contains in stdout
    report = source.with_suffix(".original.json")
    artifacts: dict[str, dict[str, str | int]] = {}
    for role, path in (build_artifacts or {}).items():
        if path.is_file():
            artifacts[role] = input_fingerprint(path)
    payload = {
        "schema": 1, "source": input_fingerprint(source),
        "memory_model": memory_model.value, "build_ok": build_ok,
        "expected_exit_code": expected_exit_code,
        "expected_stdout_contains": expected_stdout_contains,
        "run_exit_code": returncode,
        "run_ok": build_ok and returncode == expected_exit_code and stdout_ok,
        "run_stdout": stdout, "run_stderr": stderr,
        "compile_stdout": compile_output[0], "compile_stderr": compile_output[1],
        "link_stdout": link_output[0], "link_stderr": link_output[1],
        "build_artifacts": artifacts,
        "decompilation_evidence": "not_collected",
    }
    if launch is not None:
        if artifacts.get("exe", {}).get("sha256") != launch.image_sha256:
            raise ValueError("original build artifact differs from the mounted guest at launch")
        launch_record = asdict(launch)
        policy = launch.initial_device_policy()
        if policy is not None:
            launch_record["initial_dos_device_info"] = device_info_policy_document(policy)
        payload["kvikdos_launch"] = launch_record
    report.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return report
