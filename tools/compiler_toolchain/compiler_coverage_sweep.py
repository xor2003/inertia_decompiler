"""Layer: compiler coverage.
Responsibility: bind a fresh full sweep to the exact validated batch sent for rebuilding.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class _Body:
    """One verified direct result, ordered by its original work item."""

    address: int
    index: int
    payload: str
    helper: bool


def _order(records: object, address: int) -> int | None:
    """Use diagnostics only to recover order, checked by exact batch reproduction."""
    if not isinstance(records, list):
        return None
    indexes = {
        r["index"] for r in records
        if isinstance(r, dict) and type(r.get("function_addr")) is int
        and r["function_addr"] == address and type(r.get("index")) is int
    }
    return indexes.pop() if len(indexes) == 1 else None


def _stage_kind(snapshot: object) -> str | None:
    """Require both whole-tail comparisons without a conditional premise."""
    from inertia.validation.tail_validation import x86_16_tail_validation_result_preserves_behavior

    if not isinstance(snapshot, dict) or set(snapshot) != {"structuring", "postprocess"}:
        return None
    modes = set()
    for stage in snapshot.values():
        if not isinstance(stage, dict) or stage.get("status") != "stable" or stage.get("changed") is not False:
            return None
        if "entry_premise" in stage or not x86_16_tail_validation_result_preserves_behavior(stage):
            return None
        mode = stage.get("mode")
        if mode not in ("helper_model", "live_out", "binary_evidence_recovery"):
            return None
        modes.add(mode)
    return modes.pop() if len(modes) == 1 else None


def _body(path: Path) -> _Body | None:
    """Reject stale artifacts, incomplete stages and conditional workers."""
    from inertia.cli.accepted_payload_integrity import verify_accepted_payload_integrity_8616

    record = json.loads(path.read_bytes())
    if not isinstance(record, dict) or record.get("schema") != 5 or record.get("status") != "ok":
        return None
    address = int(path.name.split(".")[0], 16)
    if path.name != f"{address:08x}.result.json" or address < 0:
        return None
    index = _order(record.get("failure_diagnostics"), address)
    mode = _stage_kind(record.get("tail_validation"))
    payload = record.get("payload")
    if index is None or mode is None or not isinstance(payload, str) or record.get("partial_payload"):
        return None
    evidence = record.get("segment_program_function_evidence")
    if evidence is not None and (not isinstance(evidence, dict) or evidence.get("declared_call_consumptions") != []):
        return None
    verified = verify_accepted_payload_integrity_8616(
        payload, validated_payload_hash=record.get("validated_payload_hash"),
        gcc_checked_payload_hash=record.get("gcc_checked_payload_hash"),
    )
    if not verified.passed:
        return None
    files = list(path.parent.glob(f"{address:08x}-*.c"))
    if len(files) != 1 or files[0].read_bytes() != payload.encode():
        return None
    return _Body(address, index, payload, mode == "helper_model")


def _inventory(folder: Path, count: int) -> list[_Body] | None:
    """Load every fresh worker exactly once and reject an incomplete census."""
    paths = list(folder.glob("*.result.json"))
    if count < 1 or len(paths) != count or (folder / "partial-translation-unit.c").exists():
        return None
    bodies = []
    for path in paths:
        body = _body(path)
        if body is None:
            return None
        bodies.append(body)
    if {body.index for body in bodies} != set(range(1, count + 1)):
        return None
    return sorted(bodies, key=lambda body: body.index)


def collect_sweep(folder: Path, stdout: str, count: int) -> dict[str, object] | None:
    """Replay the canonical assembler and compare bytes before C89 adaptation."""
    from inertia.cli.cli_batch_c_output import BatchCOutputStatus8616, build_batch_c_output_8616

    try:
        bodies = _inventory(folder, count)
        emitted = (folder / "translation-unit.c").read_bytes()
    except (OSError, ValueError):
        return None
    if not bodies or not emitted or stdout.encode().count(emitted) != 1:
        return None
    batch = build_batch_c_output_8616(tuple(body.payload for body in bodies), expected_function_count=count)
    if batch.status is not BatchCOutputStatus8616.READY or batch.source.encode() != emitted:
        return None
    return {
        "schema": 1, "unit_sha256": hashlib.sha256(emitted).hexdigest(),
        "bodies": [
            {"address": body.address, "helper": body.helper, "sha256": hashlib.sha256(body.payload.encode()).hexdigest()}
            for body in bodies
        ],
    }


def _digest(value: object) -> bool:
    """Check canonical SHA-256 spelling before comparing receipt identifiers."""
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _application_addresses(bodies: list[object]) -> set[int] | None:
    """Reject duplicates and never give a modeled helper application credit."""
    seen: set[int] = set()
    applications: set[int] = set()
    for body in bodies:
        if not isinstance(body, dict) or type(body.get("helper")) is not bool or not _digest(body.get("sha256")):
            return None
        address = body.get("address")
        if type(address) is not int or address < 0 or address in seen:
            return None
        seen.add(address)
        if not body["helper"]:
            applications.add(address)
    return applications


def sweep_matches(profile: dict[str, object], scope: dict[str, object]) -> bool:
    """Cross-check the direct sweep against the independent application inventory."""
    sweep = profile.get("full_sweep")
    if not isinstance(sweep, dict) or sweep.get("schema") != 1 or not _digest(sweep.get("unit_sha256")):
        return False
    if not _digest(profile.get("prepared_source_sha256")) or profile.get("full_sweep_sha256") != _binding_digest(profile, sweep):
        return False
    bodies = sweep.get("bodies")
    count = profile.get("functions_queued")
    if type(count) is not int or not isinstance(bodies, list) or count != len(bodies):
        return False
    addresses = _application_addresses(bodies)
    emitted = scope.get("emitted_function_addresses")
    return bool(
        addresses and isinstance(emitted, list) and addresses == set(emitted)
        and _digest(scope.get("exe_sha256")) and _digest(profile.get("recompiled_source_sha256"))
        and profile.get("conditional_premises") is False and profile.get("returncode") == 0
        and scope.get("decompile_space_base") == profile.get("load_base", 0x10000)
        and scope.get("required_inventory_provenance") == "source_defined_functions@manifest_bound_build_artifacts"
        and scope.get("main_provenance") == "same_build_labels"
    )


def _binding_digest(profile: dict[str, object], receipt: dict[str, object]) -> str:
    """Pin the receipt to its build, launch and compiler input for later replay."""
    inputs = {
        key: profile.get(key)
        for key in (
            "program_scope", "entrypoint_binding", "launch_boot_sha256",
            "prepared_source_sha256", "recompiled_source_sha256",
        )
    }
    inputs["batch"] = receipt
    encoded = json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def bind_sweep(profile: dict[str, object], receipt: dict[str, object]) -> None:
    """Publish a completed sweep only after the harness has bound the rebuilt source."""
    profile["full_sweep"] = receipt
    profile["full_sweep_sha256"] = _binding_digest(profile, receipt)
