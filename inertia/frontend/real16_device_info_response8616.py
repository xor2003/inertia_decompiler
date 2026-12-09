"""Declared DOS device-information queries and canonical response bytes.

Layer: frontend shared DOS service contracts.
Responsibility: bind a stable handle inventory to its exact INT 21h/4400h
responses, including the handle and selector in each encoded response.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import StrEnum

MAX_DEVICE_HANDLES: int = 256
DEVICE_INFO_FUNCTION: int = 0x44
DEVICE_INFO_SELECTOR: int = 0
DEVICE_QUERY_PREFIX: bytes = bytes((0x21, DEVICE_INFO_FUNCTION, DEVICE_INFO_SELECTOR))
DEVICE_RECEIPT_BYTES: int = 7


def device_info_word(value: object, field: str) -> int:
    """Reject bool, coercions and values outside a guest register word."""
    if type(value) is not int or not 0 <= value <= 0xFFFF:
        raise ValueError(f"{field} must be an unsigned integer word")
    return value


@dataclass(frozen=True, slots=True)
class DeviceInformation:
    """One stable DOS handle and its explicitly declared successful DX answer."""

    handle: int
    information: int

    def __post_init__(self) -> None:
        """Check both public fields without guessing device-bit meanings."""
        device_info_word(self.handle, "device handle")
        device_info_word(self.information, "device information")


class DeviceInfoAxEffect(StrEnum):
    """Declared AX behavior on a successful device-information query."""

    PRESERVE = "preserve"
    COPY_INFORMATION = "copy_information"


@dataclass(frozen=True, slots=True)
class DeviceInfoPolicy:
    """Bounded immutable answers for preexisting handles; absent is unknown.

    A successful query clears CF and writes DX. AX is preserved unless the
    declared service also copies the information word there. Architectural
    INT frame writes belong to replay.
    Missing handles refuse rather than inventing DOS error 6. Other IOCTL
    subfunctions refuse rather than silently changing this declared state.
    """

    handles: tuple[DeviceInformation, ...]
    ax_effect: DeviceInfoAxEffect = DeviceInfoAxEffect.PRESERVE

    def __post_init__(self) -> None:
        """Require a bounded unique typed inventory with canonical order."""
        if not isinstance(self.ax_effect, DeviceInfoAxEffect):
            raise ValueError("device information requires a typed AX effect")
        if type(self.handles) is not tuple or not 1 <= len(self.handles) <= MAX_DEVICE_HANDLES:
            raise ValueError("device information needs 1..256 declared handles")
        if any(not isinstance(item, DeviceInformation) for item in self.handles):
            raise ValueError("device information requires typed handle records")
        if len({item.handle for item in self.handles}) != len(self.handles):
            raise ValueError("duplicate device information handle")
        object.__setattr__(self, "handles", tuple(sorted(self.handles, key=lambda item: item.handle)))

    def answer_ax(self, answer: DeviceInformation) -> int | None:
        """Return the low AX write, or None when AX is preserved."""
        return answer.information if self.ax_effect is DeviceInfoAxEffect.COPY_INFORMATION else None


class DeviceInfoRefusal(StrEnum):
    """Explicit service boundaries; these are not emulated DOS error returns."""

    UNKNOWN_HANDLE = "undeclared_device_information_handle"
    SUBFUNCTION = "unsupported_device_information_subfunction"


def program_device_query(
    policy: DeviceInfoPolicy, *, selector: int, handle: int,
) -> DeviceInformation | DeviceInfoRefusal:
    """Resolve one declared success without accessing host descriptors."""
    if type(selector) is not int or not 0 <= selector <= 255:
        raise ValueError("device subfunction must be a byte")
    device_info_word(handle, "device handle")
    if selector != DEVICE_INFO_SELECTOR:
        return DeviceInfoRefusal.SUBFUNCTION
    for item in policy.handles:
        if item.handle == handle:
            return item
    return DeviceInfoRefusal.UNKNOWN_HANDLE


def device_info_event_data(answer: DeviceInformation) -> bytes:
    """Retain the queried handle and complete response with the service selector."""
    return DEVICE_QUERY_PREFIX + answer.handle.to_bytes(2, "little") + answer.information.to_bytes(2, "little")


def device_info_receipt_complete(data: bytes) -> bool:
    """Reject truncated or differently selected service receipts."""
    return type(data) is bytes and len(data) == DEVICE_RECEIPT_BYTES and data[:3] == DEVICE_QUERY_PREFIX


def bind_device_info_environment_digest(base_digest: bytes, policy: object) -> str | None:
    """Bind the fixed-width handle responses to a static environment identity."""
    if policy is None:
        return base_digest.hex()
    if not isinstance(policy, DeviceInfoPolicy):
        return None
    responses = b"".join(device_info_event_data(item) for item in policy.handles)
    effect_domain = b"AX=information\x00" if policy.ax_effect is DeviceInfoAxEffect.COPY_INFORMATION else b""
    return hashlib.sha256(b"INT21/4400h\x00" + effect_domain + base_digest + responses).hexdigest()
