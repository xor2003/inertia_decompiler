"""Transport a pinned kvikdos launch into static DOS project loading.

Layer: dosunit catalog.
Responsibility: rederive a loader state from the original invocation. No
register snapshot, service site or function premise is accepted as input.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path

from tools.dosunit.catalog.real16_declared_input import DeclaredReal16Input8616, read_declared_real16_input_8616
from tools.dosunit.runtime.real16_kvikdos_launch import KvikdosLaunch
from tools.dosunit.runtime.real16_program_boot import ProgramBoot

_SCHEMA = "inertia.kvikdos_launch.v1"
_SUFFIX = ".kvikdos-launch.json"


def _serialize(launch: KvikdosLaunch, boot: ProgramBoot) -> bytes:
    """Bind the original argv and stream metadata to the projected boot."""
    record = {"schema": _SCHEMA, "launch": asdict(launch), "boot_sha256": boot.boot_sha256}
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode()


def write_launch_receipt(directory: Path, launch: KvikdosLaunch, boot: ProgramBoot) -> Path:
    """Publish one content-addressed launch input for the sweep and all workers."""
    data = _serialize(launch, boot)
    path = directory / (sha256(data).hexdigest() + _SUFFIX)
    path.write_bytes(data)
    return path.resolve()


def _decode_launch(value: object) -> KvikdosLaunch:
    """Reject malformed launch metadata before any attempt to reconstruct the boot."""
    if not isinstance(value, dict):
        raise ValueError("missing kvikdos launch metadata")
    args = value.get("argv")
    streams = value.get("standard_stream_types")
    runner, image = value.get("runner_sha256"), value.get("image_sha256")
    if not (isinstance(runner, str) and isinstance(image, str)):
        raise ValueError("kvikdos launch hashes must be strings")
    if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
        raise ValueError("invalid kvikdos launch argv")
    if not isinstance(streams, list) or len(streams) != 3:
        raise ValueError("invalid kvikdos launch stream count")
    stdin, stdout, stderr = streams
    if (stdin is not None and type(stdin) is not int) or type(stdout) is not int or type(stderr) is not int:
        raise ValueError("invalid kvikdos launch stream types")
    return KvikdosLaunch(runner, image, tuple(args), (stdin, stdout, stderr))


def is_launch_receipt(path: Path) -> bool:
    """Reserve the content-addressed launch namespace during worker reloads."""
    return path.name.endswith(_SUFFIX)


def read_project_input(
    path: Path, binary: Path, source: bytes, *, require_launch: bool = False,
) -> DeclaredReal16Input8616:
    """Recompute every projected fact and preserve the strict declaration reader."""
    if not is_launch_receipt(path):
        if require_launch:
            raise ValueError("expected a content-addressed kvikdos launch receipt")
        return read_declared_real16_input_8616(path, source)
    data = path.read_bytes()
    digest = sha256(data).hexdigest()
    if path.name != digest + _SUFFIX:
        raise ValueError("kvikdos launch receipt digest mismatch")
    document = json.loads(data)
    if not isinstance(document, dict) or document.get("schema") != _SCHEMA:
        raise ValueError("unsupported kvikdos launch schema")
    launch = _decode_launch(document.get("launch"))
    boot = launch.program_boot(binary.resolve())
    if boot is None or boot.source != source or data != _serialize(launch, boot):
        raise ValueError("kvikdos launch does not reproduce the projected boot")
    return DeclaredReal16Input8616(boot=boot, services=(), content_sha256=digest)

