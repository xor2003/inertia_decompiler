"""Report acceptance must fail closed independently of legacy success booleans."""

import json

import pytest

from tools.compiler_toolchain.compiler_coverage_result import (
    CoverageOutcome,
    CoverageScope,
    ProofDischarge,
    classify_roundtrip_report,
    classify_roundtrip_verdict,
    roundtrip_diagnostics,
)


def test_diagnostics_retain_behavior_failure_without_dumping_profile():
    row = _row()
    row["decompile_run_exit_code"] = 5
    details = roundtrip_diagnostics([row])
    assert details["run_exit_code"] == 255
    assert details["decompile_run_exit_code"] == 5
    assert "decompile_profile" not in details


@pytest.mark.parametrize(("profile", "recovery"), [
    (
        {"declared_preflight_status": "closure_refused", "declared_preflight_detail": "unresolved callsites"},
        {"declared_preflight_status": "closure_refused", "declared_preflight_detail": "unresolved callsites"},
    ),
    (
        {"acceptance_reason": "tail_validation_failed", "timed_out_functions": 1, "commands_tried": ["internal"]},
        {"acceptance_reason": "tail_validation_failed", "timed_out_functions": 1},
    ),
    (
        {"acceptance_reason": "timeout", "timeout": True},
        {"acceptance_reason": "timeout", "timeout": True},
    ),
    (
        {"acceptance_reason": "tail_validation_failed", "timed_out_functions": True, "timeout": "true"},
        {"acceptance_reason": "tail_validation_failed"},
    ),
])
def test_diagnostics_preserve_compact_recovery_evidence(profile: dict, recovery: dict) -> None:
    """Keep function-level timeout evidence beside the aggregate acceptance reason."""
    row = _row()
    row["decompile_ok"] = False
    row["decompile_profile"] = json.dumps(profile)
    details = roundtrip_diagnostics([row])
    assert details["decompile_recovery"] == recovery


def test_legacy_aggregate_failure_does_not_hide_generated_c_compile_failure():
    row = _row()
    row["decompile_ok"] = False
    row["decompile_recompile_ok"] = False
    profile = json.loads(row["decompile_profile"])
    profile["fallback_rebuild"].update(decompile_ok=True, source_contracts_passed=True)
    row["decompile_profile"] = json.dumps(profile)
    assert classify_roundtrip_report([row], "sample", 1) is CoverageOutcome.RECOMPILE_FAILED


@pytest.mark.parametrize("reason,outcome", [
    ("validation_failed", CoverageOutcome.VALIDATION_FAILED),
    ("unknown_reason", CoverageOutcome.DECOMPILE_FAILED),
])
def test_failed_function_retains_structured_failure_reason(reason, outcome):
    row = _row()
    row["decompile_ok"] = False
    profile = json.loads(row["decompile_profile"])
    profile["fallback_rebuild"]["function_debug"][0][3].update(
        returncode=4, acceptance_reason=reason,
    )
    row["decompile_profile"] = json.dumps(profile)
    assert classify_roundtrip_report([row], "sample", 1) is outcome


@pytest.mark.parametrize("timeout,outcome", [
    (True, CoverageOutcome.TIMED_OUT),
    (False, CoverageOutcome.VALIDATION_FAILED),
    ("true", CoverageOutcome.VALIDATION_FAILED),
])
def test_failed_function_timeout_precedes_uncollected_validation(timeout, outcome):
    """Use the structured deadline field, never the ambiguous CLI exit code."""
    row = _row()
    row["decompile_ok"] = False
    profile = json.loads(row["decompile_profile"])
    profile["fallback_rebuild"]["function_debug"][0][3].update(
        returncode=3, timeout=timeout, acceptance_reason="validation_failed",
        tail_validation_status="uncollected", tail_validation_uncollected=True,
    )
    row["decompile_profile"] = json.dumps(profile)
    assert classify_roundtrip_report([row], "sample", 1) is outcome


def test_direct_decompiler_timeout_is_typed_as_timed_out() -> None:
    row = {
        "name": "compare16", "build_ok": True, "run_ok": True,
        "decompile_ok": False, "decompile_skipped": False,
        "decompile_profile": json.dumps({"timeout": True}),
    }
    assert classify_roundtrip_report([row], "compare16", 1) is CoverageOutcome.TIMED_OUT


def test_primary_timeout_does_not_block_complete_fallback_acceptance() -> None:
    row = _row()
    row["decompile_ok"] = False
    profile = json.loads(row["decompile_profile"])
    profile["timeout"] = True
    profile["fallback_rebuild"].update(decompile_ok=True, source_contracts_passed=True)
    row["decompile_profile"] = json.dumps(profile)
    assert classify_roundtrip_report([row], "sample", 0) is CoverageOutcome.PASSED


def test_malformed_direct_timeout_without_fallback_is_not_timed_out() -> None:
    row = {
        "name": "sample", "build_ok": True, "run_ok": True,
        "decompile_ok": False, "decompile_skipped": False,
        "decompile_profile": json.dumps({"timeout": "true"}),
    }
    assert classify_roundtrip_report([row], "sample", 1) is CoverageOutcome.DECOMPILE_FAILED


def test_diagnostic_text_and_exit_code_do_not_imply_timeout() -> None:
    row = _row()
    row["decompile_ok"] = False
    profile = json.loads(row["decompile_profile"])
    profile.update(timeout=False, stderr="decompile timed out")
    row["decompile_profile"] = json.dumps(profile)
    assert classify_roundtrip_report([row], "sample", 124) is CoverageOutcome.DECOMPILE_FAILED


def test_primary_timeout_does_not_hide_final_validation_failure() -> None:
    """Only the final attempt for each function determines its failure class."""
    row = _row()
    row["decompile_ok"] = False
    profile = json.loads(row["decompile_profile"])
    profile["timeout"] = True
    attempts = profile["fallback_rebuild"]["function_debug"]
    attempts[0][3].update(returncode=3, timeout=True)
    attempts.append(["f", "f", "retry", {
        "returncode": 4, "timeout": False, "acceptance_reason": "validation_failed",
    }])
    row["decompile_profile"] = json.dumps(profile)
    assert classify_roundtrip_report([row], "sample", 1) is CoverageOutcome.VALIDATION_FAILED


@pytest.mark.parametrize("payload", [None, [], [{}, {}], [None]])
def test_malformed_report_has_compact_diagnostic(payload):
    assert "report_error" in roundtrip_diagnostics(payload)


def _row():
    profile = {
        "returncode": 0, "tail_validation_status": "clean", "asm_fallback": False,
        "timeout": False, "tail_validation_changed": False, "tail_validation_uncollected": False,
    }
    return {
        "name": "sample", "build_ok": True, "run_ok": True,
        "decompile_skipped": False, "decompile_ok": True, "decompile_recompile_ok": True,
        "decompile_run_ok": True, "run_exit_code": 255, "decompile_run_exit_code": 255,
        "run_stdout": "state=3\n", "decompile_run_stdout": "state=3\n",
        "decompile_profile": json.dumps({"fallback_rebuild": {
            "functions": ["f"], "function_debug": [["f", "f", "command", profile]],
        }}),
    }


def test_complete_roundtrip_is_accepted():
    assert classify_roundtrip_report([_row()], "sample", 0) is CoverageOutcome.PASSED


@pytest.mark.parametrize("field,outcome", [
    ("build_ok", CoverageOutcome.BUILD_FAILED),
    ("run_ok", CoverageOutcome.ORIGINAL_RUN_FAILED),
    ("decompile_ok", CoverageOutcome.DECOMPILE_FAILED),
    ("decompile_recompile_ok", CoverageOutcome.RECOMPILE_FAILED),
    ("decompile_run_ok", CoverageOutcome.BEHAVIOR_FAILED),
])
def test_stage_failures_remain_failures(field, outcome):
    row = _row()
    row[field] = False
    assert classify_roundtrip_report([row], "sample", 1) is outcome


@pytest.mark.parametrize("field,outcome", [
    ("build_ok", CoverageOutcome.BUILD_FAILED),
    ("run_ok", CoverageOutcome.ORIGINAL_RUN_FAILED),
])
def test_prior_failure_is_not_hidden_by_skipped_decompilation(field, outcome):
    row = _row()
    row[field] = False
    row["decompile_skipped"] = True
    assert classify_roundtrip_report([row], "sample", 1) is outcome


@pytest.mark.parametrize("attempt", [["f", "f", "command", None], ["f"], None])
def test_malformed_later_attempt_cannot_reuse_earlier_clean_result(attempt):
    row = _row()
    profile = json.loads(row["decompile_profile"])
    profile["fallback_rebuild"]["function_debug"].append(attempt)
    row["decompile_profile"] = json.dumps(profile)
    assert classify_roundtrip_report([row], "sample", 0) is CoverageOutcome.VALIDATION_FAILED


@pytest.mark.parametrize("functions", [["f", "f"], [""], [True]])
def test_invalid_function_inventory_is_not_validation_evidence(functions):
    row = _row()
    profile = json.loads(row["decompile_profile"])
    profile["fallback_rebuild"]["functions"] = functions
    row["decompile_profile"] = json.dumps(profile)
    assert classify_roundtrip_report([row], "sample", 0) is CoverageOutcome.VALIDATION_FAILED


@pytest.mark.parametrize("profile", [None, "{}", "not JSON", "[]", "null"])
def test_missing_validation_is_not_success(profile):
    row = _row()
    row["decompile_profile"] = profile
    assert classify_roundtrip_report([row], "sample", 0) is CoverageOutcome.VALIDATION_FAILED


@pytest.mark.parametrize("field,value", [
    ("tail_validation_status", "uncollected"), ("tail_validation_status", {}),
    ("asm_fallback", True), ("timeout", True), ("returncode", 4),
    ("tail_validation_changed", True), ("tail_validation_uncollected", True),
])
def test_final_function_evidence_cannot_be_hidden(field, value):
    row = _row()
    profile = json.loads(row["decompile_profile"])
    profile["fallback_rebuild"]["function_debug"][0][3][field] = value
    row["decompile_profile"] = json.dumps(profile)
    assert classify_roundtrip_report([row], "sample", 0) is CoverageOutcome.VALIDATION_FAILED


@pytest.mark.parametrize("field,value", [("decompile_run_exit_code", 1), ("decompile_run_stdout", "state=4\n")])
def test_different_observations_fail_even_with_success_flags(field, value):
    row = _row()
    row[field] = value
    assert classify_roundtrip_report([row], "sample", 0) is CoverageOutcome.BEHAVIOR_FAILED


def test_stale_wrong_missing_or_skipped_cases_cannot_pass():
    for payload in (None, [], [_row(), _row()], [{}]):
        assert classify_roundtrip_report(payload, "sample", 0) is CoverageOutcome.HARNESS_FAILED
    assert classify_roundtrip_report([_row()], "different", 0) is CoverageOutcome.HARNESS_FAILED
    assert classify_roundtrip_report([_row()], "sample", 1) is CoverageOutcome.HARNESS_FAILED
    row = _row()
    row["decompile_skipped"] = True
    assert classify_roundtrip_report([row], "sample", 0) is CoverageOutcome.NOT_ATTEMPTED


def test_conditional_premise_roundtrip_is_accepted():
    """A declared-premise conditional function with verified premises counts.

    The plan's conditional-application boundary accepts validation on
    explicit typed entry premises; the CLI already verified premise and
    payload integrity before emitting (exit 5, typed CONDITIONAL terminal
    record). Such a function is clean evidence for the round-trip census,
    while the behavioral comparison stages still gate the final verdict.
    """
    row = _row()
    profile = json.loads(row["decompile_profile"])
    function_profile = profile["fallback_rebuild"]["function_debug"][0][3]
    function_profile.update({
        "returncode": 5, "tail_validation_status": "conditional",
        "conditional_premises": True,
    })
    row["decompile_profile"] = json.dumps(profile)
    assert classify_roundtrip_report([row], "sample", 0) is CoverageOutcome.PASSED


@pytest.mark.parametrize("overrides", [
    {"returncode": 5, "tail_validation_status": "conditional"},  # no typed premises
    {"returncode": 0, "tail_validation_status": "conditional", "conditional_premises": True},
    {"returncode": 5, "tail_validation_status": "clean", "conditional_premises": True},
    {"returncode": 4, "tail_validation_status": "conditional", "conditional_premises": True},
])
def test_conditional_without_verified_premises_is_not_clean(overrides):
    """Exit status alone never authorizes the conditional acceptance lane."""
    row = _row()
    profile = json.loads(row["decompile_profile"])
    profile["fallback_rebuild"]["function_debug"][0][3].update(overrides)
    row["decompile_profile"] = json.dumps(profile)
    assert classify_roundtrip_report([row], "sample", 0) is CoverageOutcome.VALIDATION_FAILED


def _ready_profile() -> dict[str, object]:
    """Only the declared path records this composition without a fallback."""
    return {
        "conditional_case": {
            "status": "conditional_ready",
            "functions": [0x1000],
            "premises": [{"address": 0x1000}],
            "unconditional_acceptance": False,
        },
    }


@pytest.mark.parametrize("harness_exit", [0, 1])
def test_conditional_generation_retains_rebuild_failure(harness_exit: int) -> None:
    """The conditional driver folds failed compilation into its legacy decompile flag."""
    profile = _ready_profile()
    payload: list[dict[str, object]] = [{**_row(), "decompile_profile": json.dumps(profile)}]
    payload[0].update(
        decompile_ok=False, decompile_recompiled=True, decompile_recompile_ok=False,
        decompile_run_ok=False, decompile_run_exit_code=None,
    )
    verdict = classify_roundtrip_verdict(payload, "sample", harness_exit)
    assert verdict.outcome is CoverageOutcome.RECOMPILE_FAILED
    assert verdict.scope is CoverageScope.UNPROVEN
    assert verdict.proof is ProofDischarge.MISSING


@pytest.mark.parametrize("patch", [
    {"decompile_recompiled": False, "decompile_recompile_ok": False},
    {"decompile_recompiled": 1, "decompile_recompile_ok": False},
    {"decompile_recompiled": True, "decompile_recompile_ok": True},
    {},
])
def test_conditional_profile_cannot_override_failed_generation(patch: dict[str, object]) -> None:
    """A ready composition is never a fallback success receipt."""
    profile = _ready_profile()
    payload: list[dict[str, object]] = [{**_row(), "decompile_profile": json.dumps(profile)}]
    payload[0].update(decompile_ok=False, **patch)
    verdict = classify_roundtrip_verdict(payload, "sample", 0)
    assert verdict.outcome is CoverageOutcome.DECOMPILE_FAILED
    assert verdict.proof is ProofDischarge.MISSING


@pytest.mark.parametrize("corrupt", [None, [], {"decompile_ok": True, "source_contracts_passed": True}])
def test_mixed_profile_cannot_inherit_a_conditional_proof(corrupt: object) -> None:
    """Reject conflicting kinds even when both aggregate stage flags look successful."""
    profile = _ready_profile()
    profile["fallback_rebuild"] = corrupt
    for generated in (False, True):
        payload: list[dict[str, object]] = [{**_row(), "decompile_profile": json.dumps(profile)}]
        payload[0]["decompile_ok"] = generated
        verdict = classify_roundtrip_verdict(payload, "sample", 0)
        assert verdict.outcome is not CoverageOutcome.PASSED
        assert verdict.proof is ProofDischarge.MISSING


def test_attempt_evidence_keeps_completed_refusals_on_timeout(tmp_path):
    """Aggregate timeouts must not hide an earlier completed worker's cause."""
    folder = tmp_path / "CASE.attempt1-abc"
    folder.mkdir()
    row = _row()
    row["decompile_ok"] = False
    row["decompile_profile"] = json.dumps({
        "timeout": True, "commands_tried": [{"artifact_dir": str(folder)}],
    })
    failure = {
        "function_addr": 42, "status": "validation_failed", "unresolved": True,
        "terminal": {"layer": "semantics", "message": "large text"},
        "details": {"failure": "artifact_refused", "entry_jump_refusals": [
            {"kind": "entry_jump_domain_opaque_terminal_on_path", "block_addr": 51, "detail": "x" * 500},
        ]},
    }
    record = {"schema": 5, "status": "validation_failed", "elapsed": 1.5,
              "failure_diagnostics": [failure]}
    (folder / "0000002a.result.json").write_text(json.dumps(record))
    retry = dict(failure, function_addr=43, status="ok", unresolved=False)
    (folder / "0000002b.result.json").write_text(json.dumps(
        dict(record, status="ok", failure_diagnostics=[dict(failure, function_addr=43), retry])))
    (folder / "0000002c.result.json").write_text(json.dumps(record))
    (folder / "0000002d.result.json").write_text("{")
    recovery = roundtrip_diagnostics([row], case_dir=tmp_path)["decompile_recovery"]
    assert recovery["timeout"] is True
    assert recovery["worker_failures"] == [{
        "record": "CASE.attempt1-abc/0000002a.result.json", "function_addr": 42,
        "status": "validation_failed", "elapsed": 1.5, "layer": "semantics",
        "failure": "artifact_refused", "entry_jump_refusals": [
            {"kind": "entry_jump_domain_opaque_terminal_on_path", "block_addr": 51, "detail": "x" * 128}],
    }]
    assert recovery["invalid_worker_records"] == 2
    assert "worker_failures" not in roundtrip_diagnostics([row], case_dir=folder)["decompile_recovery"]
    assert "decompile_recovery" not in roundtrip_diagnostics([dict(row, decompile_ok=True)], case_dir=tmp_path)


def test_attempt_evidence_is_bounded_and_ignores_unrelated_attempts(tmp_path):
    """Only unique current attempt records count, in stable address order."""
    current = tmp_path / "CASE.attempt1-live"
    stale = tmp_path / "CASE.attempt1-stale"
    current.mkdir()
    stale.mkdir()
    (stale / "bad.result.json").write_text("{")
    for address in reversed(range(10)):
        item = {"function_addr": address, "status": "error", "unresolved": True}
        (current / f"{address:08x}.result.json").write_text(json.dumps(
            {"schema": 5, "status": "error", "failure_diagnostics": [item]}))
    alias = tmp_path / "alias"
    alias.symlink_to(stale, target_is_directory=True)
    profile = {"commands_tried": [{"artifact_dir": str(path)} for path in (current, current, alias)]}
    row = dict(_row(), decompile_ok=False, decompile_profile=json.dumps(profile))
    recovery = roundtrip_diagnostics([row], case_dir=tmp_path)["decompile_recovery"]
    assert [item["function_addr"] for item in recovery["worker_failures"]] == list(range(8))
    assert recovery["omitted_worker_failures"] == 2
    assert "invalid_worker_records" not in recovery


def test_attempt_evidence_exposes_callee_dependency(tmp_path):
    """Locate a refused call without parsing the worker's terminal message."""
    attempt = tmp_path / "CASE.attempt1-live"
    attempt.mkdir()
    cause = {"callsite_addr": 100, "callee_failure": "entry_domain_call_callee_unresolved"}
    details = {"failure": "call_preservation_unproved", "preservation_refusal": dict(cause, payload="ignore")}
    item = {"function_addr": 96, "status": "validation_failed", "unresolved": True, "details": details}
    (attempt / "00000060.result.json").write_text(json.dumps(
        {"schema": 5, "status": item["status"], "failure_diagnostics": [item]}))
    profile = {"commands_tried": [{"artifact_dir": str(attempt)}]}
    row = dict(_row(), decompile_ok=False, decompile_profile=json.dumps(profile))
    recovery = roundtrip_diagnostics([row], case_dir=tmp_path)["decompile_recovery"]
    assert recovery["worker_failures"][0]["preservation_refusal"] == cause
