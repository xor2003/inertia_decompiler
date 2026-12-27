"""Only a completely bound, clean worker sweep proves the rebuilt application."""
import hashlib
import json
from pathlib import Path

import pytest

from tools.compiler_toolchain import compiler_coverage_result as verdict


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


@pytest.fixture
def sweep(tmp_path: Path) -> tuple[Path, str, dict]:
    """Persist one application body using the real batch renderer."""
    from inertia.cli.cli_batch_c_output import build_batch_c_output_8616

    payload = "int sub_1110(void)\n{\n    return 7;\n}\n"
    unit = build_batch_c_output_8616((payload,), expected_function_count=1).source
    stage = {"status": "stable", "mode": "live_out", "changed": False}
    worker = {
        "schema": 5, "status": "ok", "payload": payload,
        "validated_payload_hash": _sha(payload), "gcc_checked_payload_hash": _sha(payload),
        "tail_validation": {"structuring": stage, "postprocess": stage},
        "failure_diagnostics": [{"index": 1, "function_addr": 0x1110}],
    }
    (tmp_path / "00001110.result.json").write_text(json.dumps(worker))
    (tmp_path / "00001110-sub_1110.c").write_text(payload)
    (tmp_path / "translation-unit.c").write_text(unit)
    profile = {
        "returncode": 0, "functions_queued": 1, "asm_fallback": False,
        "conditional_premises": False, "timeout": False, "tail_validation_status": "clean",
        "tail_validation_changed": False, "tail_validation_uncollected": False,
        "prepared_source_sha256": _sha(unit), "recompiled_source_sha256": _sha("bound C"), "load_base": 0x1100,
        "program_scope": {
            "schema": 1, "exe_sha256": _sha("exe"), "main_address": 0x1110,
            "decompile_space_base": 0x1100, "main_provenance": "same_build_labels",
            "emitted_function_addresses": [0x1110], "required_function_addresses": [0x1110],
            "required_inventory_provenance": "source_defined_functions@manifest_bound_build_artifacts",
        },
    }
    return tmp_path, unit, profile


def test_clean_sweep_does_not_override_a_failed_decompile_flag(sweep):
    """Body validation alone cannot supply a missing fallback receipt."""
    from tools.compiler_toolchain.compiler_coverage_sweep import bind_sweep, collect_sweep

    folder, unit, profile = sweep
    verified = collect_sweep(folder, unit, 1)
    assert verified is not None
    bind_sweep(profile, verified)
    assert verdict._validated_functions(json.dumps(profile))
    row = {
        "name": "sample", "build_ok": True, "run_ok": True,
        "decompile_skipped": False, "decompile_ok": False, "decompile_profile": json.dumps(profile),
    }
    result = verdict.classify_roundtrip_verdict([row], "sample", 0)
    assert result.outcome is verdict.CoverageOutcome.DECOMPILE_FAILED
    assert result.proof is verdict.ProofDischarge.MISSING


def test_full_sweep_proof_needs_authenticated_records(sweep):
    from tools.compiler_toolchain.compiler_coverage_sweep import bind_sweep, collect_sweep

    folder, unit, profile = sweep
    assert not verdict._validated_functions(json.dumps(profile))
    verified = collect_sweep(folder, unit, 1)
    assert verified is not None
    bind_sweep(profile, verified)
    assert verdict._validated_functions(json.dumps(profile))
    assert verdict._proof_discharge(profile) is verdict.ProofDischarge.UNCONDITIONAL
    profile["recompiled_source_sha256"] = _sha("changed")
    assert not verdict._validated_functions(json.dumps(profile))
    profile["recompiled_source_sha256"] = _sha("bound C")
    profile["program_scope"]["required_function_addresses"].append(0x1130)
    bind_sweep(profile, verified)
    assert not verdict._validated_functions(json.dumps(profile))
    assert verdict._proof_discharge(profile) is verdict.ProofDischarge.MISSING


@pytest.mark.parametrize("change", ["unit", "payload", "partial", "helper", "stale", "missing", "premise", "changed"])
def test_corrupted_or_conditional_worker_never_proves_full_sweep(sweep, change):
    from tools.compiler_toolchain.compiler_coverage_sweep import collect_sweep

    folder, unit, _profile = sweep
    record = folder / "00001110.result.json"
    worker = json.loads(record.read_bytes())
    if change == "unit":
        unit += "int extra(void) {return 0;}"
        (folder / "translation-unit.c").write_text(unit)
    elif change == "payload":
        worker["payload"] += " "
    elif change == "partial":
        (folder / "partial-translation-unit.c").write_text(unit)
    elif change == "helper":
        worker["tail_validation"]["postprocess"]["mode"] = "helper_model"
    elif change == "stale":
        worker["gcc_checked_payload_hash"] = _sha("other")
    elif change == "missing":
        del worker["tail_validation"]["postprocess"]
    elif change == "premise":
        worker["tail_validation"]["structuring"]["entry_premise"] = {"cs": 1}
    else:
        worker["tail_validation"]["postprocess"]["changed"] = True
    record.write_text(json.dumps(worker))
    assert collect_sweep(folder, unit, 1) is None


@pytest.mark.parametrize("field", ["emitted_function_addresses", "required_function_addresses"])
@pytest.mark.parametrize("inventory", [[0x1110, 0x1110], [4368.0], [0x1110, []], [0x1120]])
def test_full_sweep_rejects_invalid_inventories(sweep, field, inventory):
    """Rebinding the receipt cannot turn a malformed inventory into proof."""
    from tools.compiler_toolchain.compiler_coverage_sweep import bind_sweep, collect_sweep

    folder, unit, profile = sweep
    receipt = collect_sweep(folder, unit, 1)
    assert receipt is not None
    scope = profile["program_scope"]
    scope[field] = inventory
    bind_sweep(profile, receipt)
    assert not verdict._validated_functions(json.dumps(profile))
