"""Interpret existing MS C round-trip evidence without weakening its gates.

Layer: Tooling/gates.
Responsibility: classify one fresh legacy harness report into a typed outcome.
This is execution evidence, not a claim of source-feature or binary coverage.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from tools.compiler_toolchain.conditional_case_status import CaseCompositionStatus


class CoverageOutcome(StrEnum):
    """Terminal outcomes for a selected compiler-coverage case."""

    PASSED = "passed"
    HARNESS_FAILED = "harness_failed"
    BUILD_FAILED = "build_failed"
    ORIGINAL_RUN_FAILED = "original_run_failed"
    NOT_ATTEMPTED = "not_attempted"
    DECOMPILE_FAILED = "decompile_failed"
    VALIDATION_FAILED = "validation_failed"
    RECOMPILE_FAILED = "recompile_failed"
    BEHAVIOR_FAILED = "behavior_failed"
    TIMED_OUT = "timed_out"


class CoverageScope(StrEnum):
    """What a passing round-trip actually proves about program scope.

    FULL_PROGRAM means an independently authenticated original program main
    and every required non-library application body are accounted for in the
    generated source. DECLARED_FUNCTION is honest function-level fixture
    evidence: a declared-subset lane or a bound entry that is provably not the
    program main. UNPROVEN is the typed non-result when required main or
    inventory provenance is unavailable.
    """

    FULL_PROGRAM = "full_program"
    DECLARED_FUNCTION = "declared_function"
    UNPROVEN = "unproven"


class ProofDischarge(StrEnum):
    """Whether the emitted program's semantic evidence is premise-free.

    UNCONDITIONAL means the emitted bodies were semantically validated with
    no undischarged premises. CONDITIONAL means a premise-conditioned
    composition was emitted and its premises remain undischarged. MISSING is
    the typed non-result when the discharge state is absent from the recorded
    evidence (legacy reports) or no semantic proof exists.
    """

    UNCONDITIONAL = "unconditional"
    CONDITIONAL = "conditional"
    MISSING = "missing"


@dataclass(frozen=True, slots=True)
class RoundtripVerdict:
    """Typed case verdict: outcome, program scope, and proof discharge state."""

    outcome: CoverageOutcome
    scope: CoverageScope
    detail: str = ""
    proof: ProofDischarge = ProofDischarge.MISSING

    @property
    def full_program_accepted(self) -> bool:
        """True only on a passing outcome at full scope with discharged proof."""
        return (
            self.outcome is CoverageOutcome.PASSED
            and self.scope is CoverageScope.FULL_PROGRAM
            and self.proof is ProofDischarge.UNCONDITIONAL
        )


def _compact_refusal(row: dict[str, object]) -> dict[str, object]:
    """Project call dependencies and entry refusals onto the same bounded fields."""
    keys = ("kind", "failure", "block_addr", "callsite_addr", "detail", "callee_failure",
            "callee_entry_refusal", "target_failure")
    return {k: v[:128] if isinstance(v, str) else v for k, v in row.items()
            if k in keys and type(v) in (str, int)}


def _compact_worker_causes(item: dict[str, object]) -> dict[str, object]:
    """Keep typed causes, coordinates and bounded context, leaving verbose details in the record."""
    result: dict[str, object] = {}
    terminal = item.get("terminal")
    if isinstance(terminal, dict) and isinstance(terminal.get("layer"), str):
        result["layer"] = terminal["layer"][:96]
    details = item.get("details")
    if isinstance(details, dict):
        if isinstance(details.get("failure"), str):
            result["failure"] = details["failure"][:128]
        preservation = details.get("preservation_refusal")
        if isinstance(preservation, dict):
            result["preservation_refusal"] = _compact_refusal(preservation)
        for key in ("entry_jump_refusals", "entry_call_failures", "refusals"):
            rows = details.get(key)
            if isinstance(rows, list) and rows:
                result[key] = [_compact_refusal(row) for row in rows[:3] if isinstance(row, dict)]
    return result


def _worker_record(path: Path) -> tuple[str, object, list[object]]:
    """Read the final status, duration and diagnostic history from one regular worker record."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("Not a regular worker record")
    record = json.loads(path.read_bytes())
    if not isinstance(record, dict) or record.get("schema") != 5:
        raise ValueError("Unknown worker schema")
    status = record.get("status")
    if not isinstance(status, str) or not status or len(status) > 96:
        raise ValueError("Missing worker status")
    diagnostics = record.get("failure_diagnostics")
    if not isinstance(diagnostics, list):
        raise ValueError("Missing worker diagnostics")
    return status, record.get("elapsed"), diagnostics


def _worker_refusal(path: Path) -> dict[str, object] | None:
    """Project the last diagnostic matching the final status without reclassifying it."""
    status, elapsed, diagnostics = _worker_record(path)
    for item in reversed(diagnostics):
        if not isinstance(item, dict) or item.get("status") != status:
            continue
        address = item.get("function_addr")
        if type(address) is not int or address < 0 or path.name != f"{address:08x}.result.json":
            raise ValueError("Worker address does not match its record")
        # The producer owns the verdict. Never reclassify a display status
        # or resurface an earlier failure after a successful retry.
        if item.get("unresolved") is False:
            return None
        if item.get("unresolved") is not True:
            raise ValueError("Missing worker verdict")
        result: dict[str, object] = {
            "record": f"{path.parent.name}/{path.name}", "function_addr": address, "status": status,
        }
        if isinstance(elapsed, (float, int)) and not isinstance(elapsed, bool) and 0 <= elapsed < float("inf"):
            result["elapsed"] = elapsed
        result.update(_compact_worker_causes(item))
        return result
    raise ValueError("No matching worker diagnostic")


def _attempt_records(attempts: list[object], case_dir: Path) -> list[Path]:
    """Read only immediate attempt directories named in this case report."""
    paths: set[Path] = set()
    for attempt in attempts:
        folder = attempt.get("artifact_dir") if isinstance(attempt, dict) else None
        if not isinstance(folder, str):
            continue
        directory = Path(folder)
        if (directory.parent == case_dir and directory.name not in ("", "..")
                and not directory.is_symlink() and directory.is_dir()):
            paths.update(directory.glob("*.result.json"))
    return sorted(paths)


def _attempt_evidence(profile: dict[str, object], case_dir: Path) -> dict[str, object]:
    """Keep bounded evidence from completed workers even when their parent timed out."""
    attempts = profile.get("commands_tried")
    if not isinstance(attempts, list):
        return {}
    failures: list[dict[str, object]] = []
    invalid = 0
    for path in _attempt_records(attempts, case_dir):
        try:
            failure = _worker_refusal(path)
        except (OSError, ValueError):
            invalid += 1
            continue
        if failure is not None:
            failures.append(failure)
    result: dict[str, object] = {}
    if failures:
        result["worker_failures"] = failures[:8]
        if len(failures) > 8:
            result["omitted_worker_failures"] = len(failures) - 8
    if invalid:
        result["invalid_worker_records"] = invalid
    return result


def roundtrip_diagnostics(payload: object, *, case_dir: Path | None = None) -> dict[str, object]:
    """Keep bounded failure evidence so debugging need not dump legacy profiles."""
    if not isinstance(payload, list) or len(payload) != 1 or not isinstance(payload[0], dict):
        return {"report_error": "Expected exactly one case report"}
    row = payload[0]
    fields = ("build_ok", "run_ok", "decompile_ok", "decompile_recompile_ok", "decompile_run_ok",
              "run_exit_code", "decompile_run_exit_code")
    result: dict[str, object] = {name: row.get(name) for name in fields}
    profile = _decompile_profile(row)
    if profile is None:
        return result
    if row.get("decompile_ok") is False:
        recovery: dict[str, object] = {}
        for name, field_type in (
            ("acceptance_reason", str), ("timeout", bool), ("timed_out_functions", int),
            ("declared_preflight_status", str), ("declared_preflight_detail", str),
            ("declared_indirect_callsites", list),
        ):
            value = profile.get(name)
            if type(value) is field_type:
                recovery[name] = value
        if case_dir is not None:
            recovery.update(_attempt_evidence(profile, case_dir))
        if recovery:
            result["decompile_recovery"] = recovery
    fallback = profile.get("fallback_rebuild")
    if isinstance(fallback, dict):
        result["rebuilt_exit_code"] = fallback.get("run_exit_code")
        result["source_contracts_passed"] = fallback.get("source_contracts_passed")
    return result


def _verified_sweep(profile: dict[str, object]) -> bool:
    """Require clean individual bodies and independently established program scope."""
    from tools.compiler_toolchain.compiler_coverage_sweep import sweep_matches

    record = _program_scope(profile)
    return (
        "fallback_rebuild" not in profile and "conditional_case" not in profile
        and _clean_function(profile) and record is not None
        and _inventory_scope(record)[0] is CoverageScope.FULL_PROGRAM
        and sweep_matches(profile, record)
    )


def _validated_functions(profile_text: object) -> bool:
    """Require final clean evidence for every selected application function."""
    if not isinstance(profile_text, str):
        return False
    try:
        profile = json.loads(profile_text)
    except json.JSONDecodeError:
        return False
    if not isinstance(profile, dict):
        return False
    if "full_sweep" in profile:
        return _verified_sweep(profile)
    if "fallback_rebuild" in profile:
        fallback = profile["fallback_rebuild"]
        return (
            "conditional_case" not in profile
            and isinstance(fallback, dict)
            and _fallback_discharge(fallback) is not ProofDischarge.MISSING
        )
    return _ready_composition(profile.get("conditional_case"))


def _ready_composition(conditional: object) -> bool:
    """Require a unique application inventory with one premise per emitted body."""
    if not isinstance(conditional, dict) or conditional.get("status") != CaseCompositionStatus.CONDITIONAL_READY:
        return False
    functions = conditional.get("functions")
    premises = conditional.get("premises")
    if not isinstance(functions, list) or not functions or not isinstance(premises, list):
        return False
    return (
        all(type(address) is int for address in functions)
        and len(set(functions)) == len(functions)
        and len(premises) == len(functions)
    )


def _fallback_discharge(fallback: dict[str, object]) -> ProofDischarge:
    """Aggregate the final validation attempt of each selected emitted body."""
    functions, attempts = fallback.get("functions"), fallback.get("function_debug")
    if not isinstance(functions, list) or not functions or not isinstance(attempts, list):
        return ProofDischarge.MISSING
    if any(not isinstance(name, str) or not name for name in functions) or len(set(functions)) != len(functions):
        return ProofDischarge.MISSING
    final = _final_function_attempts(attempts)
    if final is None:
        return ProofDischarge.MISSING
    discharge = ProofDischarge.UNCONDITIONAL
    for name in functions:
        body = final.get(name)
        if body is None or not _clean_function(body):
            return ProofDischarge.MISSING
        if body["tail_validation_status"] == "conditional":
            discharge = ProofDischarge.CONDITIONAL
    return discharge


def _final_function_attempts(attempts: list[object]) -> dict[str, dict[str, object]] | None:
    """Reject malformed attempts instead of silently retaining an earlier pass."""
    final: dict[str, dict[str, object]] = {}
    for attempt in attempts:
        if not isinstance(attempt, list) or len(attempt) < 4:
            return None
        name, profile = attempt[0], attempt[3]
        if not isinstance(name, str) or not name or not isinstance(profile, dict):
            return None
        final[name] = profile
    return final


def _clean_function(profile: dict[str, object] | None) -> bool:
    """Check the final typed report fields, not rendered C or diagnostic text."""
    if profile is None:
        return False
    returncode = profile.get("returncode")
    conditional = (
        type(returncode) is int and returncode == 5
        and profile.get("tail_validation_status") == "conditional"
        and profile.get("conditional_premises") is True
    )
    return (
        type(returncode) is int and (returncode == 0 or conditional)
        and (profile.get("tail_validation_status") in ("clean", "passed") or conditional)
        and profile.get("asm_fallback") is False
        and profile.get("timeout") is False
        and profile.get("tail_validation_changed") is False
        and profile.get("tail_validation_uncollected") is False
    )


def _matching_observations(row: dict[str, object]) -> CoverageOutcome:
    """Require concrete original/recompiled exit and output observations."""
    observations = ("run_exit_code", "decompile_run_exit_code", "run_stdout", "decompile_run_stdout")
    if any(field not in row for field in observations):
        return CoverageOutcome.HARNESS_FAILED
    if type(row["run_exit_code"]) is not int or type(row["decompile_run_exit_code"]) is not int:
        return CoverageOutcome.HARNESS_FAILED
    if not isinstance(row["run_stdout"], str) or not isinstance(row["decompile_run_stdout"], str):
        return CoverageOutcome.HARNESS_FAILED
    if row["run_exit_code"] != row["decompile_run_exit_code"] or row["run_stdout"] != row["decompile_run_stdout"]:
        return CoverageOutcome.BEHAVIOR_FAILED
    return CoverageOutcome.PASSED


def _legacy_generation_failure(row: dict[str, object]) -> CoverageOutcome | None:
    """Recover the failed stage without treating a composition as fallback evidence.

    The conditional builder reports the compile result in both legacy flags.
    It can explain a failed rebuild, but cannot override a failed flag to pass.
    Only a validated fallback with independent source checks can resume.
    """
    profile = _decompile_profile(row)
    if profile is not None and "full_sweep" not in profile:
        fallback = profile.get("fallback_rebuild")
        if isinstance(fallback, dict) and "conditional_case" not in profile:
            if (
                fallback.get("decompile_ok") is True
                and fallback.get("source_contracts_passed") is True
                and _fallback_discharge(fallback) is not ProofDischarge.MISSING
            ):
                return None
        elif (
            "fallback_rebuild" not in profile
            and _ready_composition(profile.get("conditional_case"))
            and row.get("decompile_recompiled") is True
            and row.get("decompile_recompile_ok") is False
        ):
            return CoverageOutcome.RECOMPILE_FAILED
    return _decompilation_failure(row.get("decompile_profile"))


def _decompilation_failure(profile_text: object) -> CoverageOutcome:
    """Preserve final deadline and validation evidence without parsing stderr."""
    if not isinstance(profile_text, str):
        return CoverageOutcome.DECOMPILE_FAILED
    try:
        profile = json.loads(profile_text)
    except json.JSONDecodeError:
        return CoverageOutcome.DECOMPILE_FAILED
    if isinstance(profile, dict) and isinstance(profile.get("declared_preflight_status"), str):
        return CoverageOutcome.HARNESS_FAILED
    fallback = profile.get("fallback_rebuild") if isinstance(profile, dict) else None
    attempts = fallback.get("function_debug") if isinstance(fallback, dict) else None
    final = _final_function_attempts(attempts) if isinstance(attempts, list) else None
    if final is not None:
        # A deadline can prevent validation from being collected. Preserve that
        # cause, but never infer it from the CLI's shared error exit codes.
        if any(function.get("timeout") is True for function in final.values()):
            return CoverageOutcome.TIMED_OUT
        for function in final.values():
            if (not _clean_function(function)
                    and function.get("acceptance_reason") == CoverageOutcome.VALIDATION_FAILED.value):
                return CoverageOutcome.VALIDATION_FAILED
        if final:
            return CoverageOutcome.DECOMPILE_FAILED
    if isinstance(profile, dict) and profile.get("timeout") is True:
        return CoverageOutcome.TIMED_OUT
    return CoverageOutcome.DECOMPILE_FAILED


def _stage_failure(row: dict[str, object]) -> CoverageOutcome | None:
    """Inspect the recorded stages in execution order, stopping on the first failure."""
    stages = (
        ("build_ok", CoverageOutcome.BUILD_FAILED),
        ("run_ok", CoverageOutcome.ORIGINAL_RUN_FAILED),
        ("decompile_ok", CoverageOutcome.DECOMPILE_FAILED),
        ("decompile_recompile_ok", CoverageOutcome.RECOMPILE_FAILED),
        ("decompile_run_ok", CoverageOutcome.BEHAVIOR_FAILED),
    )
    for field, failure in stages:
        if field == "decompile_ok" and row.get("decompile_skipped") is not False:
            return CoverageOutcome.NOT_ATTEMPTED
        value = row.get(field)
        if field == "decompile_ok" and value is False:
            generation_failure = _legacy_generation_failure(row)
            if generation_failure is not None:
                return generation_failure
            continue
        if type(value) is not bool:
            return CoverageOutcome.HARNESS_FAILED
        if value is False:
            return failure
    return None


def classify_roundtrip_report(payload: object, case: str, returncode: int) -> CoverageOutcome:
    """Require one matching case and complete stage evidence before acceptance."""
    if not isinstance(payload, list) or len(payload) != 1:
        return CoverageOutcome.HARNESS_FAILED
    row = payload[0]
    if not isinstance(row, dict) or row.get("name") != case:
        return CoverageOutcome.HARNESS_FAILED
    failed_stage = _stage_failure(row)
    if failed_stage is not None:
        return failed_stage
    if not _validated_functions(row.get("decompile_profile")):
        return CoverageOutcome.VALIDATION_FAILED
    if returncode != 0:
        return CoverageOutcome.HARNESS_FAILED
    return _matching_observations(row)


def _decompile_profile(row: dict[str, object]) -> dict[str, object] | None:
    """Decode the typed decompile profile carried inside one report row."""
    profile_text = row.get("decompile_profile")
    if not isinstance(profile_text, str):
        return None
    try:
        profile = json.loads(profile_text)
    except json.JSONDecodeError:
        return None
    return profile if isinstance(profile, dict) else None


def _program_scope(profile: dict[str, object]) -> dict[str, object] | None:
    """Return independently produced program-scope provenance, if coherent.

    ``program_scope`` is emitted by the harness only from independent
    providers (same-build labels for the original main, a native inventory for
    required bodies). It is never derived from the user-selected declared
    subset, the self-signed conditional record, or the generated wrapper.
    """
    record = profile.get("program_scope")
    if not isinstance(record, dict) or record.get("schema") != 1:
        return None
    main = record.get("main_address")
    if main is not None and (type(main) is not int or main < 0):
        return None
    exe_sha = record.get("exe_sha256")
    if exe_sha is not None and not isinstance(exe_sha, str):
        return None
    base = record.get("decompile_space_base")
    if base is not None and (type(base) is not int or base < 0):
        return None
    for key in ("required_function_addresses", "emitted_function_addresses"):
        values = record.get(key)
        if values is not None and not (
            isinstance(values, list) and all(type(item) is int and item >= 0 for item in values)
        ):
            return None
        if isinstance(values, list) and len(set(values)) != len(values):
            return None
    return record


def _bound_symbol_address(symbol: object) -> int | None:
    """Decode a bound ``sub_<hex>`` symbol name into its native address."""
    if not isinstance(symbol, str) or not symbol.startswith("sub_"):
        return None
    try:
        return int(symbol[4:], 16)
    except ValueError:
        return None


def _required_inventory(record: dict[str, object]) -> list[int] | None:
    """Return the independent required-body list, or None when unproven.

    An empty list can never prove whole-program coverage: a required
    inventory that names no bodies authenticates nothing.
    """
    required = record.get("required_function_addresses")
    if not isinstance(required, list) or not required:
        return None
    return required


def _emitted_inventory(
    record: dict[str, object], validated: set[int],
) -> set[int] | None:
    """Return the agreed emitted set, or None for missing/contradictory records.

    ``validated`` is the set of bodies the decompile actually produced for
    this lane (for example the conditional-case function list). The
    independently parsed ``emitted_function_addresses`` must agree with it:
    a discrepancy means at least one record is wrong, which is a typed
    non-result rather than a union to be forgiven.
    """
    recorded = record.get("emitted_function_addresses")
    if not isinstance(recorded, list) or not recorded:
        return None
    recorded_set = set(recorded)
    if validated and recorded_set != validated:
        return None
    return recorded_set


def _inventory_scope(record: dict[str, object] | None) -> tuple[CoverageScope, str]:
    """Decide whether the emitted set accounts for every required body."""
    if record is None:
        return CoverageScope.UNPROVEN, "program_scope provenance record unavailable"
    required = _required_inventory(record)
    if required is None:
        return CoverageScope.UNPROVEN, "required-function inventory unavailable or empty"
    main = record.get("main_address")
    if type(main) is not int or main not in required:
        return CoverageScope.UNPROVEN, "authenticated main absent from the required inventory"
    emitted = _emitted_inventory(record, set())
    if emitted is None:
        return CoverageScope.UNPROVEN, "emitted-function inventory unavailable"
    if main not in emitted:
        return CoverageScope.UNPROVEN, "authenticated main absent from the emitted inventory"
    if not set(required) <= emitted:
        return CoverageScope.UNPROVEN, "required application bodies are missing from the emitted set"
    return CoverageScope.FULL_PROGRAM, "emitted set covers the independently required inventory"


def _conditional_functions(profile: dict[str, object]) -> set[int]:
    """Return the declared-lane emitted function addresses, if recorded."""
    conditional = profile.get("conditional_case")
    if not isinstance(conditional, dict):
        return set()
    functions = conditional.get("functions")
    if not isinstance(functions, list):
        return set()
    return {item for item in functions if type(item) is int}


def _main_provenance_scope(
    record: dict[str, object] | None,
    bound_address: int | None,
    emitted: set[int],
    *,
    image_sha256: str | None = None,
) -> tuple[CoverageScope, str]:
    """Resolve scope for a bound entry using independent main provenance.

    FULL_PROGRAM requires the bound address to equal the authenticated
    original main *and* the independently required inventory to be covered.
    A proven mismatch is DECLARED_FUNCTION; missing provenance is UNPROVEN.
    """
    if record is None or type(record.get("main_address")) is not int:
        return (
            CoverageScope.UNPROVEN,
            "independently authenticated original main unavailable; needs a "
            "program_scope provider (same-build labels or native metadata)",
        )
    if image_sha256 is not None and record.get("exe_sha256") != image_sha256:
        return (
            CoverageScope.UNPROVEN,
            "program_scope build does not match the declared input image; "
            "scope provenance belongs to a foreign build",
        )
    main = record["main_address"]
    assert type(main) is int
    if bound_address is not None and bound_address != main:
        return (
            CoverageScope.DECLARED_FUNCTION,
            f"bound entry 0x{bound_address:x} is not the authenticated "
            f"program main 0x{main:x}",
        )
    if bound_address is None:
        return CoverageScope.UNPROVEN, "bound entry symbol is not an address record"
    required = _required_inventory(record)
    if required is None:
        return (
            CoverageScope.UNPROVEN,
            "bound entry is the authenticated main, but required-function "
            "inventory is unavailable or empty; needs "
            "program_scope.required_function_addresses",
        )
    if main not in required:
        return (
            CoverageScope.UNPROVEN,
            "bound entry is the authenticated main, but that main is absent "
            "from the independently required inventory",
        )
    emitted_set = _emitted_inventory(record, emitted)
    if emitted_set is None:
        return (
            CoverageScope.UNPROVEN,
            "bound entry is the authenticated main, but the emitted-function "
            "inventory is unavailable or contradicts the validated set",
        )
    if main not in emitted_set:
        return (
            CoverageScope.UNPROVEN,
            "bound entry is the authenticated main, but that main is absent "
            "from the emitted inventory",
        )
    if not set(required) <= emitted_set:
        return (
            CoverageScope.UNPROVEN,
            "bound entry is the authenticated main, but required application "
            "bodies are missing from the emitted set",
        )
    return (
        CoverageScope.FULL_PROGRAM,
        "bound entry is the authenticated original main and the emitted set "
        "covers the independently required inventory",
    )


def _roundtrip_scope(row: dict[str, object]) -> tuple[CoverageScope, str]:
    """Classify what a passing round-trip proves about whole-program scope."""
    profile = _decompile_profile(row)
    if profile is None:
        return CoverageScope.UNPROVEN, "decompile profile unavailable"
    binding = profile.get("entrypoint_binding")
    if not isinstance(binding, dict):
        return CoverageScope.UNPROVEN, "entrypoint binding record required"
    record = _program_scope(profile)
    kind = binding.get("kind")
    bound_address = _bound_symbol_address(binding.get("symbol"))
    if kind == "premise_adapter":
        return (
            CoverageScope.DECLARED_FUNCTION,
            "premise-adapter wrapper discards the callee result and returns the "
            "expected exit code; this is declared-function evidence only",
        )
    conditional = profile.get("conditional_case")
    if isinstance(conditional, dict):
        emitted = _conditional_functions(profile)
        image_sha256 = conditional.get("image_sha256")
        scope, detail = _main_provenance_scope(
            record, bound_address, emitted,
            image_sha256=image_sha256 if isinstance(image_sha256, str) else None,
        )
        if scope is CoverageScope.FULL_PROGRAM:
            return scope, detail
        return (
            CoverageScope.DECLARED_FUNCTION,
            "declared-subset fixture lane proves function-level coverage; "
            + detail,
        )
    status, symbol = binding.get("status"), binding.get("symbol")
    if status == "existing" and symbol == "main":
        scope, detail = _inventory_scope(record)
        if scope is CoverageScope.FULL_PROGRAM:
            return scope, "generated program contains the original main and covers the required inventory"
        return scope, "generated main present but " + detail
    if status == "bound":
        return _main_provenance_scope(record, bound_address, set())
    return CoverageScope.UNPROVEN, f"entrypoint binding status {status!r} is not program proof"


def _proof_discharge(profile: dict[str, object] | None) -> ProofDischarge:
    """Use the composition's discharge receipt, or aggregate final fallback body proofs."""
    if not isinstance(profile, dict):
        return ProofDischarge.MISSING
    if "full_sweep" in profile:
        return ProofDischarge.UNCONDITIONAL if _verified_sweep(profile) else ProofDischarge.MISSING
    conditional = profile.get("conditional_case")
    if conditional is None:
        fallback = profile.get("fallback_rebuild")
        return _fallback_discharge(fallback) if isinstance(fallback, dict) else ProofDischarge.MISSING
    if not isinstance(conditional, dict):
        return ProofDischarge.MISSING
    flag = conditional.get("unconditional_acceptance")
    if flag is True:
        return ProofDischarge.UNCONDITIONAL
    if flag is False:
        return ProofDischarge.CONDITIONAL
    return ProofDischarge.MISSING


def classify_roundtrip_verdict(payload: object, case: str, returncode: int) -> RoundtripVerdict:
    """Classify outcome, program scope, and proof discharge together."""
    outcome = classify_roundtrip_report(payload, case, returncode)
    if outcome is not CoverageOutcome.PASSED or not isinstance(payload, list) or not payload:
        return RoundtripVerdict(
            outcome, CoverageScope.UNPROVEN, proof=ProofDischarge.MISSING)
    row = payload[0]
    scope, detail = _roundtrip_scope(row) if isinstance(row, dict) else (
        CoverageScope.UNPROVEN, "report row unavailable")
    proof = _proof_discharge(_decompile_profile(row) if isinstance(row, dict) else None)
    if scope is CoverageScope.FULL_PROGRAM and proof is not ProofDischarge.UNCONDITIONAL:
        detail = (
            detail + "; " if detail else ""
        ) + f"acceptance requires unconditional proof; discharge={proof.value}"
    return RoundtripVerdict(outcome, scope, detail, proof)
