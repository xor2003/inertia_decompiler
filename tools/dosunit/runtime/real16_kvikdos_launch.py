"""Pinned, static top-level kvikdos launch projection.

Layer: dosunit runtime.
Responsibility: reconstruct the boot exclusively from exact executable,
runner, invocation and stream evidence shared by build and CLI owners.
"""

from __future__ import annotations

import hashlib
import stat
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from inertia.frontend.real16_bios_clock8616 import BIOS_CLOCK_ROLLOVER_ADDRESS
from inertia.frontend.real16_device_info_response8616 import DeviceInfoPolicy, DeviceInformation
from inertia.frontend.real16_kvikdos_launch import (
    KVIKDOS_ENV_SEGMENT,
    KVIKDOS_RUNNER_SHA256,
    initial_mz_registers,
    initial_program_arena,
    initial_vectors,
)
from inertia.frontend.real16_kvikdos_resize import KvikdosSplitTailPolicy
from inertia.frontend.real16_kvikdos_startup import KvikdosStartupPolicy
from tools.dosunit.runtime.real16_program_boot import (
    BOOT_REGISTERS,
    ProgramBoot,
    ProgramEnvironment,
    program_from_mz_bytes,
)
from tools.dosunit.runtime.real16_program_memory import InitialMemoryRegion
from tools.dosunit.runtime.real16_program_vectors import VectorPolicy
from tools.dosunit.runtime.real16_program_version import VersionPolicy
from tools.dosunit.runtime.real16_replay_model import SegOffset


@dataclass(frozen=True)
class KvikdosLaunch:
    """Identify the pinned host runner, mounted guest bytes and actual launch arguments."""

    runner_sha256: str
    image_sha256: str
    argv: tuple[str, ...]
    standard_stream_types: tuple[int | None, int, int]

    def program_boot(self, exe: Path) -> ProgramBoot | None:
        """Bind the static MZ boot projection to the same mounted program and launch options."""
        if not self.argv or not self.argv[0]:
            return None
        guest = f"c:\\{exe.name}"
        expected = (f"--mount=c:{exe.parent}/", "--drive=c", "--cwd-dos=c:\\", f"--prog={guest}", guest)
        if self.argv[1:] not in (expected, (*expected[:3], "--dpmi=off", *expected[3:])):
            return None
        if not guest.isascii() or "\\" in exe.name or "/" in exe.name or ":" in exe.name:
            return None
        data = exe.read_bytes()
        if hashlib.sha256(data).hexdigest() != self.image_sha256:
            raise ValueError("MZ bytes changed after the original launch")
        registers = initial_mz_registers(data, self.runner_sha256)
        if registers is None:
            return None
        values = asdict(registers)
        environment = ProgramEnvironment(
            psp_segment=registers.ds, allocation=initial_program_arena(),
            registers=tuple((key, values[key]) for key in sorted(BOOT_REGISTERS)),
            fs=registers.fs, gs=registers.gs,
            extra_memory=(
                InitialMemoryRegion(SegOffset(0, 0), initial_vectors()),
                InitialMemoryRegion(SegOffset(0, BIOS_CLOCK_ROLLOVER_ADDRESS), b"\0"),
                # run.c assigns PATH to the DOS executable directory, then
                # writes a second NUL, one additional string and argv[0].
                InitialMemoryRegion(
                    SegOffset(KVIKDOS_ENV_SEGMENT, 0),
                    b"PATH=c:\\\0\0\x01\0" + guest.encode("ascii") + b"\0",
                ),
            ),
            resize_policy=KvikdosSplitTailPolicy.fresh_launch(),
            version_policy=VersionPolicy(5, 0, 255, 0),
            vector_policy=VectorPolicy(SegOffset(0x54, 0x21)),
            device_info_policy=self.initial_device_policy(),
        )
        from inertia.ir.real16_declared_interrupt8616 import declared_environment_digest_8616

        digest = declared_environment_digest_8616(environment)
        if not isinstance(digest, str):
            return None
        policy = KvikdosStartupPolicy(self.runner_sha256, self.image_sha256, digest)
        return program_from_mz_bytes(data, replace(environment, kvikdos_startup=policy))

    def initial_device_policy(self) -> DeviceInfoPolicy | None:
        """Project startup handle answers for the measured kvikdos runner.

        Its get_linux_fd maps AUX to stderr and PRN to stdout. Its 4400h
        handler classifies the underlying descriptor with fstat. A missing
        stream measurement supplies no answer for that stream or its aliases.
        """
        if self.runner_sha256 != KVIKDOS_RUNNER_SHA256:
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
