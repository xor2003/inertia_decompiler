"""Explicit device-information responses for initialized real16 replay.

Layer: dosunit concrete execution contracts.
Responsibility: admit only INT21/AX4400 queries for declared stable handles,
retain their exact response words and reject unknown handles/subfunctions.
Responses describe a caller-declared environment, not inferred host devices.
Handle creation, close, duplication and setting device information are outside
this immutable policy; the execution owner must continue refusing those calls.
"""

from __future__ import annotations

from inertia.frontend.real16_device_info_response8616 import (
    DEVICE_QUERY_PREFIX as DEVICE_QUERY_PREFIX,
)
from inertia.frontend.real16_device_info_response8616 import (
    DEVICE_RECEIPT_BYTES as DEVICE_RECEIPT_BYTES,
)
from inertia.frontend.real16_device_info_response8616 import (
    MAX_DEVICE_HANDLES,
    DeviceInfoAxEffect,
    DeviceInfoPolicy,
    DeviceInformation,
    device_info_word,
)
from inertia.frontend.real16_device_info_response8616 import (
    DeviceInfoRefusal as DeviceInfoRefusal,
)
from inertia.frontend.real16_device_info_response8616 import (
    device_info_event_data as device_info_event_data,
)
from inertia.frontend.real16_device_info_response8616 import (
    device_info_receipt_complete as device_info_receipt_complete,
)
from inertia.frontend.real16_device_info_response8616 import (
    program_device_query as program_device_query,
)


def device_info_policy_document(policy: DeviceInfoPolicy | None) -> dict[str, object] | None:
    """Serialize the canonical explicit handle inventory for identity and CLI."""
    if policy is None:
        return None
    doc: dict[str, object] = {
        "handles": [{"handle": item.handle, "information": item.information} for item in policy.handles],
    }
    if policy.ax_effect is not DeviceInfoAxEffect.PRESERVE:
        doc["ax_effect"] = policy.ax_effect.value
    return doc


def parse_device_info_policy(value: object) -> DeviceInfoPolicy | None:
    """Read exact declared words; no implicit standard handles or host probes."""
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) not in ({"handles"}, {"handles", "ax_effect"}):
        raise ValueError("dos_device_info requires handles and accepts only an optional ax_effect")
    rows = value["handles"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_DEVICE_HANDLES:
        raise ValueError("dos_device_info handles must contain 1..256 records")
    handles: list[DeviceInformation] = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"handle", "information"}:
            raise ValueError("device information record needs handle and information")
        handles.append(DeviceInformation(device_info_word(row["handle"], "handle"), device_info_word(row["information"], "information")))
    return DeviceInfoPolicy(tuple(handles), DeviceInfoAxEffect(value.get("ax_effect", "preserve")))
