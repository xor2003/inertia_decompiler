"""Verified DOS startup contracts for a pinned full-grant MZ launch.

Layer: frontend.
Responsibility: identify the exact loader inputs, scope the DOS dispatch
table and distinguish automatic startup policies from manual declarations.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from typing import Protocol, runtime_checkable

from inertia.frontend.real16_bios_clock8616 import BIOS_CLOCK_FUNCTION, BIOS_CLOCK_VECTOR
from inertia.frontend.real16_device_info_response8616 import DEVICE_INFO_FUNCTION, DEVICE_INFO_SELECTOR
from inertia.frontend.real16_kvikdos_launch import KVIKDOS_RUNNER_SHA256
from inertia.frontend.real16_resize_response8616 import INT21_RESIZE_FUNCTION_8616
from inertia.frontend.real16_vector_response8616 import (
    DOS_DISPATCH_SLOT_8616,
    INT21_GET_VECTOR_8616,
    INT21_SET_VECTOR_8616,
)
from inertia.frontend.real16_version_response8616 import INT21_VERSION_FUNCTION_8616, INT21_VERSION_VECTOR_8616


class KvikdosStartupService(Enum):
    """Services for which the launch owner supplies a complete effect model."""

    CLOCK = "clock"
    VERSION = "version"
    RESIZE = "resize"
    VECTOR = "vector"
    DEVICE_INFO = "device_info"


@dataclass(frozen=True, slots=True)
class KvikdosStartupPolicy:
    """Bind the observed loader identity, original MZ and initial machine state."""

    runner_sha256: str
    image_sha256: str
    environment_sha256: str

    def __post_init__(self) -> None:
        """Require canonical SHA-256 identities from the pinned launch adapter."""
        if self.runner_sha256 != KVIKDOS_RUNNER_SHA256:
            raise ValueError("unsupported kvikdos startup runner")
        for digest in (self.image_sha256, self.environment_sha256):
            if type(digest) is not str or len(digest) != 64 or bytes.fromhex(digest).hex() != digest:
                raise ValueError("invalid kvikdos launch digest")

    def digest(self) -> str:
        """Separate launch authority from an otherwise identical manual environment."""
        payload = bytes.fromhex(self.runner_sha256 + self.image_sha256 + self.environment_sha256)
        return sha256(b"kvikdos-mz-startup-v4\0" + payload).hexdigest()

    def service(self, vector: int, function: int, selector: int | None) -> KvikdosStartupService | None:
        """Require full AX for DOS services and only AH for BIOS clock reads."""
        if type(vector) is not int or type(function) is not int:
            return None
        if vector == BIOS_CLOCK_VECTOR and function == BIOS_CLOCK_FUNCTION:
            if selector is None or (type(selector) is int and 0 <= selector <= 0xFF):
                return KvikdosStartupService.CLOCK
            return None
        if vector != INT21_VERSION_VECTOR_8616 or type(selector) is not int or not 0 <= selector <= 0xFF:
            return None
        if function == INT21_VERSION_FUNCTION_8616 and selector == 0:
            return KvikdosStartupService.VERSION
        if function == INT21_RESIZE_FUNCTION_8616:
            return KvikdosStartupService.RESIZE
        # The pinned reader returns the live slot in ES:BX. Keep the DOS
        # dispatcher outside this policy and retain the narrower write contract.
        if function == INT21_GET_VECTOR_8616 and selector != DOS_DISPATCH_SLOT_8616:
            return KvikdosStartupService.VECTOR
        if function == INT21_SET_VECTOR_8616 and selector == 0:
            return KvikdosStartupService.VECTOR
        if function == DEVICE_INFO_FUNCTION and selector == DEVICE_INFO_SELECTOR:
            return KvikdosStartupService.DEVICE_INFO
        return None


@runtime_checkable
class StartupEnvironment(Protocol):
    """An optional policy surface on a DOS runtime adapter."""

    kvikdos_startup: KvikdosStartupPolicy | None


def startup_policy(environment: object) -> KvikdosStartupPolicy | None:
    """Leave legacy environment adapters outside automatic service dispatch."""
    if isinstance(environment, StartupEnvironment):
        return environment.kvikdos_startup
    return None



def bind_startup_digest(environment: object, digest: str | None) -> str | None:
    """Reject a stale startup policy and preserve ordinary declared-environment identities."""
    policy = startup_policy(environment)
    if policy is None:
        return digest
    return policy.digest() if digest == policy.environment_sha256 else None
