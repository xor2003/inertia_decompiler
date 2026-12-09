"""Typed coverage-scope verdict tests for the round-trip acceptance path.

A passing observable round-trip (matching exit/stdout) proves program scope
only through independent evidence: an authenticated original main and an
accounted required-body inventory. Declared-subset and adapter-wrapper cases
remain honest function-level fixtures and may never satisfy full-program
acceptance.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from tools.compiler_toolchain import build_msc6_examples
from tools.compiler_toolchain.build_msc6_examples import (
    _LABEL_SPACE_BASE,
    _cod_blocks_match_image,
)
from tools.compiler_toolchain.compiler_coverage_result import (
    CoverageOutcome,
    CoverageScope,
    ProofDischarge,
    classify_roundtrip_verdict,
)


def _conditional_profile(
    *,
    functions: list[int],
    binding: dict[str, object],
    program_scope: dict[str, object] | None = None,
    unconditional: bool = False,
    image_sha256: str | None = None,
) -> dict[str, object]:
    """Build the declared-subset profile shape the harness records."""
    conditional: dict[str, object] = {
        "status": "conditional_ready",
        "functions": functions,
        "premises": [{"entry": address} for address in functions],
        "unconditional_acceptance": unconditional,
    }
    if image_sha256 is not None:
        conditional["image_sha256"] = image_sha256
    profile: dict[str, object] = {
        "conditional_case": conditional,
        "entrypoint_binding": binding,
    }
    if program_scope is not None:
        profile["program_scope"] = program_scope
    return profile


def _fallback_profile(
    *,
    functions: list[str],
    binding: dict[str, object],
    program_scope: dict[str, object] | None = None,
) -> dict[str, object]:
    """Build the whole-selection fallback profile shape the harness records."""
    attempts = [
        [
            name,
            "",
            "",
            {
                "returncode": 0,
                "tail_validation_status": "clean",
                "asm_fallback": False,
                "timeout": False,
                "tail_validation_changed": False,
                "tail_validation_uncollected": False,
            },
        ]
        for name in functions
    ]
    profile: dict[str, object] = {
        "fallback_rebuild": {
            "functions": functions,
            "function_debug": attempts,
            "decompile_ok": True,
            "source_contracts_passed": True,
        },
        "entrypoint_binding": binding,
    }
    if program_scope is not None:
        profile["program_scope"] = program_scope
    return profile


def _scope_record(
    *,
    main: int | None,
    required: list[int] | None,
    emitted: list[int] | None,
    exe_sha256: str | None = None,
) -> dict[str, object]:
    """Build a coherent independent program-scope provenance record."""
    return {
        "schema": 1,
        "exe_sha256": exe_sha256,
        "main_address": main,
        "main_provenance": "same_build_labels" if main is not None else "unavailable",
        "required_function_addresses": required,
        "required_inventory_provenance": (
            "source_defined_functions@same_build_labels" if required is not None else "unavailable"
        ),
        "emitted_function_addresses": emitted,
    }


def _report_row(profile: dict[str, object], *, exit_code: int = 255) -> list[dict[str, object]]:
    """Build a complete passing-stage report row carrying the profile."""
    return [
        {
            "name": "pointer_memory",
            "build_ok": True,
            "run_ok": True,
            "decompile_ok": True,
            "decompile_skipped": False,
            "decompile_recompile_ok": True,
            "decompile_run_ok": True,
            "decompile_profile": json.dumps(profile),
            "run_exit_code": exit_code,
            "decompile_run_exit_code": exit_code,
            "run_stdout": "",
            "decompile_run_stdout": "",
        }
    ]


class TestDeclaredFunctionScope:
    """Declared-subset evidence stays function-level, never full-program."""

    def test_point_helper_only_shape_rejected_as_full_program(self) -> None:
        """The observed POINT shape: bound fill_bytes helper, adapter wrapper."""
        payload = _report_row(
            _conditional_profile(
                functions=[0x1F60],
                binding={
                    "status": "bound", "symbol": "sub_1f60", "detail": None,
                    "kind": "premise_adapter",
                },
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.outcome is CoverageOutcome.PASSED
        assert verdict.scope is CoverageScope.DECLARED_FUNCTION
        assert verdict.full_program_accepted is False

    def test_point_shape_without_kind_field_stays_declared_function(self) -> None:
        """Legacy reports lacking the kind field are still fixture evidence."""
        payload = _report_row(
            _conditional_profile(
                functions=[0x1F60],
                binding={"status": "bound", "symbol": "sub_1f60", "detail": None},
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.DECLARED_FUNCTION
        assert verdict.full_program_accepted is False

    def test_premise_adapter_is_function_scope_even_with_scope_record(self) -> None:
        """A hardcoded-exit adapter can never be whole-program evidence."""
        payload = _report_row(
            _fallback_profile(
                functions=["sub_1f60", "sub_204a"],
                binding={
                    "status": "bound", "symbol": "sub_1f60", "detail": None,
                    "kind": "premise_adapter",
                },
                program_scope=_scope_record(
                    main=0x204A, required=[0x1F60, 0x204A], emitted=[0x1F60, 0x204A],
                ),
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.DECLARED_FUNCTION
        assert verdict.full_program_accepted is False


class TestFullProgramScope:
    """Full-program acceptance needs authenticated main plus full inventory."""

    def test_authenticated_main_with_complete_inventory_accepted(self) -> None:
        """Bound entry equals same-build main and every required body is emitted."""
        payload = _report_row(
            _fallback_profile(
                functions=["sub_204a", "sub_1f60", "sub_2100"],
                binding={
                    "status": "bound", "symbol": "sub_204a", "detail": None,
                    "kind": "result_propagating",
                },
                program_scope=_scope_record(
                    main=0x204A,
                    required=[0x204A, 0x1F60, 0x2100],
                    emitted=[0x204A, 0x1F60, 0x2100],
                ),
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.outcome is CoverageOutcome.PASSED
        assert verdict.scope is CoverageScope.FULL_PROGRAM
        assert verdict.full_program_accepted is True

    def test_declared_lane_upgrades_when_main_and_inventory_proven(self) -> None:
        """Unconditional declared closure over authenticated main plus all bodies
        is full program."""
        image = "a" * 64
        payload = _report_row(
            _conditional_profile(
                functions=[0x204A, 0x1F60],
                binding={
                    "status": "bound", "symbol": "sub_204a", "detail": None,
                    "kind": "result_propagating",
                },
                program_scope=_scope_record(
                    main=0x204A,
                    required=[0x204A, 0x1F60],
                    emitted=[0x204A, 0x1F60],
                    exe_sha256=image,
                ),
                image_sha256=image,
                unconditional=True,
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.FULL_PROGRAM
        assert verdict.full_program_accepted is True

    def test_complete_inventory_does_not_discharge_conditional_proof(self) -> None:
        """Full inventory keeps its true scope; undischarged premises still
        block acceptance."""
        image = "a" * 64
        payload = _report_row(
            _conditional_profile(
                functions=[0x204A, 0x1F60],
                binding={
                    "status": "bound", "symbol": "sub_204a", "detail": None,
                    "kind": "result_propagating",
                },
                program_scope=_scope_record(
                    main=0x204A,
                    required=[0x204A, 0x1F60],
                    emitted=[0x204A, 0x1F60],
                    exe_sha256=image,
                ),
                image_sha256=image,
                unconditional=False,
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.FULL_PROGRAM
        assert verdict.proof is ProofDischarge.CONDITIONAL
        assert not verdict.full_program_accepted
        assert "discharge=conditional" in verdict.detail

    def test_missing_discharge_state_rejects_acceptance(self) -> None:
        """A legacy conditional record without a discharge field is unproven
        proof, never silently unconditional."""
        image = "a" * 64
        profile = _conditional_profile(
            functions=[0x204A, 0x1F60],
            binding={
                "status": "bound", "symbol": "sub_204a", "detail": None,
                "kind": "result_propagating",
            },
            program_scope=_scope_record(
                main=0x204A,
                required=[0x204A, 0x1F60],
                emitted=[0x204A, 0x1F60],
                exe_sha256=image,
            ),
            image_sha256=image,
            unconditional=False,
        )
        del profile["conditional_case"]["unconditional_acceptance"]
        verdict = classify_roundtrip_verdict(_report_row(profile), "pointer_memory", 0)
        assert verdict.scope is CoverageScope.FULL_PROGRAM
        assert verdict.proof is ProofDischarge.MISSING
        assert not verdict.full_program_accepted
        assert "discharge=missing" in verdict.detail

    def test_missing_profile_reports_missing_proof(self) -> None:
        """No decompile profile means no semantic evidence to report."""
        payload = _report_row({})
        del payload[0]["decompile_profile"]
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.UNPROVEN
        assert verdict.proof is ProofDischarge.MISSING
        assert not verdict.full_program_accepted

    def test_malformed_conditional_record_does_not_upgrade_proof(self) -> None:
        """A corrupt conditional_case cannot stand in for discharged proof."""
        image = "a" * 64
        profile: dict[str, object] = {
            "conditional_case": "not-a-record",
            "entrypoint_binding": {
                "kind": "result_propagating", "status": "bound", "symbol": "sub_204a",
            },
            "program_scope": _scope_record(
                main=0x204A, required=[0x204A], emitted=[0x204A], exe_sha256=image,
            ),
        }
        verdict = classify_roundtrip_verdict(_report_row(profile), "pointer_memory", 0)
        assert verdict.proof is ProofDischarge.MISSING
        assert not verdict.full_program_accepted

    def test_existing_main_with_complete_inventory_accepted(self) -> None:
        """A generated original main with covered inventory is full program."""
        payload = _report_row(
            _fallback_profile(
                functions=["sub_204a", "sub_1f60"],
                binding={"status": "existing", "symbol": "main", "detail": None, "kind": "existing_main"},
                program_scope=_scope_record(
                    main=0x204A,
                    required=[0x204A, 0x1F60],
                    emitted=[0x204A, 0x1F60],
                ),
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.FULL_PROGRAM
        assert verdict.full_program_accepted is True


class TestUnprovenScope:
    """Missing main or inventory provenance is a typed non-result."""

    def test_bound_main_without_inventory_is_unproven(self) -> None:
        """Authenticated main alone does not account for required bodies."""
        payload = _report_row(
            _fallback_profile(
                functions=["sub_204a", "sub_1f60"],
                binding={
                    "status": "bound", "symbol": "sub_204a", "detail": None,
                    "kind": "result_propagating",
                },
                program_scope=_scope_record(main=0x204A, required=None, emitted=[0x204A, 0x1F60]),
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.UNPROVEN
        assert "required_function_addresses" in verdict.detail
        assert verdict.full_program_accepted is False

    def test_bound_main_missing_required_body_is_unproven(self) -> None:
        """An omitted required application body prevents full-program acceptance."""
        payload = _report_row(
            _fallback_profile(
                functions=["sub_204a", "sub_1f60"],
                binding={
                    "status": "bound", "symbol": "sub_204a", "detail": None,
                    "kind": "result_propagating",
                },
                program_scope=_scope_record(
                    main=0x204A,
                    required=[0x204A, 0x1F60, 0x2100],
                    emitted=[0x204A, 0x1F60],
                ),
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.UNPROVEN
        assert "missing" in verdict.detail
        assert verdict.full_program_accepted is False

    def test_bound_entry_without_main_provenance_is_unproven(self) -> None:
        """No independent main authentication means no full-program proof."""
        payload = _report_row(
            _fallback_profile(
                functions=["sub_204a", "sub_1f60"],
                binding={
                    "status": "bound", "symbol": "sub_204a", "detail": None,
                    "kind": "result_propagating",
                },
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.UNPROVEN
        assert "program_scope" in verdict.detail
        assert verdict.full_program_accepted is False

    def test_existing_main_without_inventory_is_unproven(self) -> None:
        """A generated main still requires independently accounted bodies."""
        payload = _report_row(
            _fallback_profile(
                functions=["sub_204a", "sub_1f60"],
                binding={"status": "existing", "symbol": "main", "detail": None, "kind": "existing_main"},
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.UNPROVEN
        assert verdict.full_program_accepted is False

    def test_foreign_build_scope_record_is_unproven(self) -> None:
        """A scope record bound to a different image must not prove coverage."""
        payload = _report_row(
            _conditional_profile(
                functions=[0x204A, 0x1F60],
                binding={
                    "status": "bound", "symbol": "sub_204a", "detail": None,
                    "kind": "result_propagating",
                },
                program_scope=_scope_record(
                    main=0x204A,
                    required=[0x204A, 0x1F60],
                    emitted=[0x204A, 0x1F60],
                    exe_sha256="b" * 64,
                ),
                image_sha256="a" * 64,
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.DECLARED_FUNCTION
        assert "foreign" in verdict.detail
        assert verdict.full_program_accepted is False


class TestForgedProvenance:
    """Forged or incoherent provenance records cannot upgrade scope."""

    def test_wrong_schema_is_rejected(self) -> None:
        payload = _report_row(
            _fallback_profile(
                functions=["sub_204a"],
                binding={
                    "status": "bound", "symbol": "sub_204a", "detail": None,
                    "kind": "result_propagating",
                },
                program_scope={"schema": 2, "main_address": 0x204A},
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.UNPROVEN
        assert verdict.full_program_accepted is False

    def test_string_main_address_is_rejected(self) -> None:
        payload = _report_row(
            _fallback_profile(
                functions=["sub_204a"],
                binding={
                    "status": "bound", "symbol": "sub_204a", "detail": None,
                    "kind": "result_propagating",
                },
                program_scope={"schema": 1, "main_address": "0x204a"},
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.UNPROVEN
        assert verdict.full_program_accepted is False

    def test_duplicate_required_addresses_are_rejected(self) -> None:
        payload = _report_row(
            _fallback_profile(
                functions=["sub_204a", "sub_1f60"],
                binding={
                    "status": "bound", "symbol": "sub_204a", "detail": None,
                    "kind": "result_propagating",
                },
                program_scope=_scope_record(
                    main=0x204A,
                    required=[0x204A, 0x204A],
                    emitted=[0x204A, 0x1F60],
                ),
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.UNPROVEN
        assert verdict.full_program_accepted is False

    def test_mismatched_bound_entry_is_declared_function(self) -> None:
        """A bound helper provably different from main is function-level only."""
        payload = _report_row(
            _conditional_profile(
                functions=[0x1F60],
                binding={
                    "status": "bound", "symbol": "sub_1f60", "detail": None,
                    "kind": "result_propagating",
                },
                program_scope=_scope_record(main=0x204A, required=[0x1F60], emitted=[0x1F60]),
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is CoverageScope.DECLARED_FUNCTION
        assert "0x204a" in verdict.detail
        assert verdict.full_program_accepted is False


class TestOutcomeIntegrity:
    """Scope classification never masks an observable failure outcome."""

    def test_failed_outcome_is_unproven_scope(self) -> None:
        row = _report_row(
            _conditional_profile(
                functions=[0x1F60],
                binding={"status": "bound", "symbol": "sub_1f60", "detail": None},
            )
        )
        row[0]["decompile_run_ok"] = False
        verdict = classify_roundtrip_verdict(row, "pointer_memory", 0)
        assert verdict.outcome is CoverageOutcome.BEHAVIOR_FAILED
        assert verdict.scope is CoverageScope.UNPROVEN
        assert verdict.full_program_accepted is False

    def test_mismatched_observations_cannot_pass(self) -> None:
        row = _report_row(
            _conditional_profile(
                functions=[0x1F60],
                binding={"status": "bound", "symbol": "sub_1f60", "detail": None},
            )
        )
        row[0]["decompile_run_exit_code"] = 0
        verdict = classify_roundtrip_verdict(row, "pointer_memory", 0)
        assert verdict.outcome is CoverageOutcome.BEHAVIOR_FAILED
        assert verdict.full_program_accepted is False


class TestEntryBindingKind:
    """The typed binding kind distinguishes wrapper forms without C-text checks."""

    def test_propagating_wrapper_kind(self) -> None:
        from tools.compiler_toolchain.msc6_entrypoint import (
            EntryBindingKind,
            bind_msc6_fixture_entrypoint,
        )

        binding = bind_msc6_fixture_entrypoint(
            "int sub_204a(void){return 255;}", main_address=0x204A,
        )
        assert binding.kind is EntryBindingKind.RESULT_PROPAGATING
        assert binding.defined_symbols == ("sub_204a",)

    def test_premise_adapter_kind(self) -> None:
        from tools.compiler_toolchain.msc6_entrypoint import (
            EntryBindingKind,
            bind_msc6_fixture_entrypoint,
        )

        premise = {"memory": [{"address": 0xFFFE, "data": "ffff03000800"}]}
        binding = bind_msc6_fixture_entrypoint(
            "int sub_1f60(int a, int b){return a+b;}",
            main_address=0x1F60, entry_premise=premise, expected_exit_code=255,
        )
        assert binding.kind is EntryBindingKind.PREMISE_ADAPTER
        assert binding.defined_symbols == ("sub_1f60",)

    def test_existing_main_kind(self) -> None:
        from tools.compiler_toolchain.msc6_entrypoint import (
            EntryBindingKind,
            bind_msc6_fixture_entrypoint,
        )

        binding = bind_msc6_fixture_entrypoint(
            "int helper(void){return 7;} int main(void){return helper();}",
            main_address=None,
        )
        assert binding.kind is EntryBindingKind.EXISTING_MAIN
        assert set(binding.defined_symbols) == {"helper", "main"}


class TestParentCounterexamples:
    """Parent-reviewed negatives: no acceptance path around the contract."""

    def _conditional_row(
        self, *, required: list[int], emitted: list[int], image: bool,
    ) -> list[dict[str, object]]:
        """Parent probe shape: result-propagating bound main via conditional lane."""
        program_scope = {
            "schema": 1, "main_address": 4096,
            "required_function_addresses": required,
            "emitted_function_addresses": emitted,
        }
        conditional: dict[str, object] = {
            "functions": [4096], "unconditional_acceptance": False,
        }
        if image:
            program_scope["exe_sha256"] = "a" * 64
            conditional["image_sha256"] = "a" * 64
        profile = {
            "entrypoint_binding": {
                "kind": "result_propagating", "status": "bound", "symbol": "sub_1000",
            },
            "conditional_case": conditional,
            "program_scope": program_scope,
        }
        return _report_row(profile)

    @pytest.mark.parametrize("required,emitted", [([], []), ([8192], [8192])])
    @pytest.mark.parametrize("image", [False, True])
    def test_no_full_program_without_authenticated_main_inventory(
        self, required: list[int], emitted: list[int], image: bool,
    ) -> None:
        """Neither empty inventory nor omitted main establishes program coverage."""
        payload = self._conditional_row(required=required, emitted=emitted, image=image)
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is not CoverageScope.FULL_PROGRAM
        assert verdict.full_program_accepted is False

    def test_boolean_main_address_is_rejected(self) -> None:
        """bool is an int subclass; it is never a valid address record."""
        payload = _report_row(
            _conditional_profile(
                functions=[4096],
                binding={
                    "kind": "result_propagating", "status": "bound", "symbol": "sub_1000",
                },
                program_scope=_scope_record(
                    main=True, required=[4096], emitted=[4096],
                ),
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is not CoverageScope.FULL_PROGRAM

    def test_contradictory_emitted_inventories_rejected(self) -> None:
        """The recorded emitted set must agree with the validated functions."""
        payload = _report_row(
            _conditional_profile(
                functions=[4096],
                binding={
                    "kind": "result_propagating", "status": "bound", "symbol": "sub_1000",
                },
                program_scope=_scope_record(
                    main=4096, required=[4096], emitted=[4096, 8192],
                ),
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is not CoverageScope.FULL_PROGRAM

    def test_missing_exe_identity_is_rejected_when_image_bound(self) -> None:
        """A record without exe identity cannot bind to the declared image."""
        payload = _report_row(
            _conditional_profile(
                functions=[4096],
                binding={
                    "kind": "result_propagating", "status": "bound", "symbol": "sub_1000",
                },
                image_sha256="a" * 64,
                program_scope=_scope_record(
                    main=4096, required=[4096], emitted=[4096],
                ),
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is not CoverageScope.FULL_PROGRAM

    def test_main_omitted_from_emitted_set_rejected(self) -> None:
        """Authenticated main must appear among the emitted bodies."""
        payload = _report_row(
            _fallback_profile(
                functions=["sub_1000", "sub_2000"],
                binding={
                    "kind": "result_propagating", "status": "bound", "symbol": "sub_1000",
                },
                program_scope=_scope_record(
                    main=4096, required=[4096, 8192], emitted=[8192],
                ),
            )
        )
        verdict = classify_roundtrip_verdict(payload, "pointer_memory", 0)
        assert verdict.scope is not CoverageScope.FULL_PROGRAM


_PROVIDER_LABELS = {
    "helper": 0x10010, "_helper": 0x10010,
    "main": 0x100FA, "_main": 0x100FA,
}



class TestCodImageStrictness:
    """Recorded zero bytes are data, not relocation evidence."""

    def _image(self, body: bytes) -> bytes:
        header = bytearray(64)
        header[0:2] = b"MZ"
        header[8:10] = (4).to_bytes(2, "little")
        return bytes(header) + body

    def test_zero_literal_mutant_cannot_authenticate(self) -> None:
        """Listing mov ax,0 must not bind a binary with mov ax,1."""
        image = self._image(bytes.fromhex("b80100c3"))
        result = _cod_blocks_match_image(
            image,
            {"main": _LABEL_SPACE_BASE},
            {"main": [(0, bytes.fromhex("b80000c3"))]},
        )
        assert result is not True
        assert result is None

    def test_confirmed_zero_literal_authenticates(self) -> None:
        """Listing mov ax,0 binds a binary that really returns zero."""
        image = self._image(bytes.fromhex("b80000c3"))
        result = _cod_blocks_match_image(
            image,
            {"main": _LABEL_SPACE_BASE},
            {"main": [(0, bytes.fromhex("b80000c3"))]},
        )
        assert result is True

    def test_relocation_span_admits_linker_resolved_operand(self) -> None:
        """Documented fixup positions may differ; only those positions."""
        image = self._image(bytes.fromhex("e8d900c3"))
        blocks = {"main": [(0, bytes.fromhex("e80000c3"))]}
        unproven = _cod_blocks_match_image(
            image, {"main": _LABEL_SPACE_BASE}, blocks,
        )
        assert unproven is None
        bound = _cod_blocks_match_image(
            image, {"main": _LABEL_SPACE_BASE}, blocks,
            relocations={"main": frozenset({1, 2})},
        )
        assert bound is True

    def test_relocation_span_does_not_cover_other_differences(self) -> None:
        """A fixup record never launders a differing opcode."""
        image = self._image(bytes.fromhex("e9d900c3"))
        result = _cod_blocks_match_image(
            image, {"main": _LABEL_SPACE_BASE},
            {"main": [(0, bytes.fromhex("e80000c3"))]},
            relocations={"main": frozenset({1, 2})},
        )
        assert result is False

class TestProgramScopeProvider:
    """The same-build inventory provider emits honest typed provenance."""

    SOURCE = (
        "int helper(int x) { return x + 1; }\n"
        "int main(void) { return helper(1); }\n"
    )

    def _stage(self, tmp_path: Path, *, stem: str = "SIMPLE", source: str | None = None):
        """Stage a coherent same-build case: source, manifest, exe, COD.

        The COD records ``helper`` at listing offset 0 and ``main`` at 0xEA;
        the image places helper at module offset 0x10 and main at 0xFA,
        matching the harness label space at 0x10000.
        """
        text = self.SOURCE if source is None else source
        src = tmp_path / f"{stem}.C"
        src.write_text(text, encoding="utf-8")
        image = bytearray(1024)
        image[0:2] = b"MZ"
        image[4:6] = (2).to_bytes(2, "little")  # two complete pages
        image[16:18] = (512).to_bytes(2, "little")  # stack top at arena end
        image[8:10] = (32).to_bytes(2, "little")  # 512-byte header
        image[512 + 0x10 : 512 + 0x13] = b"\x55\x8b\xec"  # helper body
        image[512 + 0xFA : 512 + 0xFD] = b"\x55\x8b\xec"  # main body
        exe = tmp_path / f"{stem}.EXE"
        exe.write_bytes(bytes(image))
        cod = tmp_path / f"{stem}.COD"
        cod.write_text(
            "\tASSUME\tCS: _TEXT\n"
            "_helper\tPROC NEAR\n"
            "\t*** 000000\t55 \t\t\tpush\tbp\n"
            "\t*** 000001\t8b ec \t\t\tmov\tbp,sp\n"
            "_helper\tENDP\n"
            "_main\tPROC NEAR\n"
            "\t*** 0000ea\t55 \t\t\tpush\tbp\n"
            "\t*** 0000eb\t8b ec \t\t\tmov\tbp,sp\n"
            "_main\tENDP\n",
            encoding="utf-8",
        )
        map_path = tmp_path / f"{stem}.MAP"
        map_path.write_text("segments and publics\n", encoding="utf-8")

        def _fingerprint(path: Path) -> dict[str, object]:
            return {
                "path": str(path),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "files": 1, "bytes": path.stat().st_size,
            }

        manifest = {
            "schema": 1, "build_ok": True, "memory_model": "small",
            "source": _fingerprint(src),
            "build_artifacts": {
                "exe": _fingerprint(exe),
                "cod": _fingerprint(cod),
                "map": _fingerprint(map_path),
            },
        }
        (tmp_path / f"{stem}.original.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )
        options = build_msc6_examples._DecompileValidateOptions(
            exe_path=exe,
            out_dir=tmp_path,
            kvikdos=tmp_path,
            msc6_root=tmp_path,
            decompile_py=tmp_path / "decompile.py",
            decompile_timeout=1,
            decompile_run_timeout=1,
            decompile_stage_timeout=None,
            decompile_mode="functions",
            decompile_cod_path=None,
            decompile_max_functions=0,
            expected_exit_code=255,
            expected_stdout_contains=None,
            runtime_source_names=(),
            decompile_safe_names=None,
            decompile_function_discovery_backend="sidecars",
            decompile_seed_engine="",
            decompile_rizin_timeout=1,
            decompile_force_rizin_8616=False,
            decompile_ignore_local_sidecar_hints=False,
            decompile_pat_backend=None,
            decompile_signature_catalog=None,
            decompile_fallback_rebuild=None,
            memory_model=build_msc6_examples.MSCMemoryModel.SMALL,
            toolchain=None,
            decompile_declared_input=None,
        )
        return options

    def _declared_input(self, tmp_path: Path, exe: Path, segment: int = 0x1F5):
        """Write a declared-input document bound to the staged image."""
        from tools.dosunit.tests.test_real16_declared_input import _document, _environment_fields

        document = _document(
            exe.read_bytes(),
            _environment_fields(psp_segment=segment - 16, allocation=bytes(768)),
        )
        path = tmp_path / "declared.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_manifest_bound_inventory_maps_through_labels(self, tmp_path: Path) -> None:
        options = self._stage(tmp_path)
        record = build_msc6_examples._program_scope_record(
            options, dict(_PROVIDER_LABELS), [0x10010, 0x100FA],
        )
        assert record["main_address"] == 0x100FA
        assert record["required_function_addresses"] == [0x10010, 0x100FA]
        assert (
            record["required_inventory_provenance"]
            == "source_defined_functions@manifest_bound_build_artifacts"
        )
        assert record["emitted_function_addresses"] == [0x10010, 0x100FA]
        assert isinstance(record["exe_sha256"], str) and len(record["exe_sha256"]) == 64

    def test_declared_base_maps_to_decompiler_space(self, tmp_path: Path) -> None:
        options = self._stage(tmp_path)
        declared = self._declared_input(tmp_path, options.exe_path)
        options = replace(options, decompile_declared_input=declared)
        record = build_msc6_examples._program_scope_record(
            options, dict(_PROVIDER_LABELS), [0x1F60, 0x204A],
        )
        assert record["decompile_space_base"] == 0x1F50
        assert record["main_address"] == 0x204A
        assert record["required_function_addresses"] == [0x1F60, 0x204A]

    def test_entry_address_conflicting_with_boot_refuses_base(self, tmp_path: Path) -> None:
        options = self._stage(tmp_path)
        from tools.dosunit.tests.test_real16_declared_input import _document_with_function_entry

        source, document, spec = _document_with_function_entry()
        options.exe_path.write_bytes(source)
        declared = tmp_path / "entry.json"
        declared.write_text(json.dumps(document))
        options = replace(options, decompile_declared_input=declared)
        assert build_msc6_examples._decompile_space_base(options) == spec.load_segment << 4

        document["function_entries"][0]["load_segment"] += 1
        declared.write_text(json.dumps(document))
        assert build_msc6_examples._decompile_space_base(options) is None

    def test_foreign_declared_input_rejects_base(self, tmp_path: Path) -> None:
        options = self._stage(tmp_path)
        foreign = tmp_path / "OTHER.EXE"
        foreign.write_bytes(b"MZ" + bytes(64))
        declared = self._declared_input(tmp_path, foreign)
        options = replace(options, decompile_declared_input=declared)
        record = build_msc6_examples._program_scope_record(
            options, dict(_PROVIDER_LABELS), [0x1F60, 0x204A],
        )
        assert record["required_function_addresses"] is None
        assert "unavailable" in record["required_inventory_provenance"]

    def test_missing_manifest_is_typed_unavailable(self, tmp_path: Path) -> None:
        options = self._stage(tmp_path)
        (tmp_path / "SIMPLE.original.json").unlink()
        record = build_msc6_examples._program_scope_record(
            options, dict(_PROVIDER_LABELS), [0x10010, 0x100FA],
        )
        assert record["required_function_addresses"] is None
        assert "unavailable" in record["required_inventory_provenance"]

    def test_source_sha_mismatch_is_typed_unavailable(self, tmp_path: Path) -> None:
        options = self._stage(tmp_path)
        (tmp_path / "SIMPLE.C").write_text(
            self.SOURCE + "int extra(void) { return 0; }\n", encoding="utf-8"
        )
        record = build_msc6_examples._program_scope_record(
            options, dict(_PROVIDER_LABELS), [0x10010, 0x100FA],
        )
        assert record["required_function_addresses"] is None
        assert "unavailable" in record["required_inventory_provenance"]

    def test_unbound_translation_unit_is_typed_unavailable(self, tmp_path: Path) -> None:
        options = self._stage(tmp_path)
        (tmp_path / "EXTRA.C").write_text(
            "int extra(void) { return 0; }\n", encoding="utf-8"
        )
        record = build_msc6_examples._program_scope_record(
            options, dict(_PROVIDER_LABELS), [0x10010, 0x100FA],
        )
        assert record["required_function_addresses"] is None
        assert "unbound" in record["required_inventory_provenance"]

    def test_stale_cod_bytes_are_inconsistent(self, tmp_path: Path) -> None:
        options = self._stage(tmp_path)
        cod = tmp_path / "SIMPLE.COD"
        cod.write_text(cod.read_text(encoding="utf-8").replace("55 ", "90 "), encoding="utf-8")
        record = build_msc6_examples._program_scope_record(
            options, dict(_PROVIDER_LABELS), [0x10010, 0x100FA],
        )
        assert record["required_function_addresses"] is None
        assert "inconsistent" in record["required_inventory_provenance"]

    def test_missing_label_mapping_is_typed_unavailable(self, tmp_path: Path) -> None:
        options = self._stage(tmp_path)
        record = build_msc6_examples._program_scope_record(
            options, {"main": 0x100FA, "_main": 0x100FA}, [0x100FA],
        )
        assert record["required_function_addresses"] is None
        assert "missing" in record["required_inventory_provenance"]

    def test_conflicting_alias_labels_are_typed_unavailable(self, tmp_path: Path) -> None:
        options = self._stage(tmp_path)
        labels = dict(_PROVIDER_LABELS)
        labels["_helper"] = 0x10020
        record = build_msc6_examples._program_scope_record(
            options, labels, [0x10010, 0x100FA],
        )
        assert record["required_function_addresses"] is None
        assert "unavailable" in record["required_inventory_provenance"]

    def test_duplicate_label_addresses_are_inconsistent(self, tmp_path: Path) -> None:
        options = self._stage(tmp_path)
        labels = {"main": 0x100FA, "helper": 0x100FA}
        record = build_msc6_examples._program_scope_record(
            options, labels, [0x100FA],
        )
        assert record["required_function_addresses"] is None
        assert "inconsistent" in record["required_inventory_provenance"]

    def test_manifest_without_artifacts_is_typed_unavailable(self, tmp_path: Path) -> None:
        """Legacy manifests written before artifact binding stay unproven."""
        options = self._stage(tmp_path)
        manifest = json.loads((tmp_path / "SIMPLE.original.json").read_text())
        del manifest["build_artifacts"]
        (tmp_path / "SIMPLE.original.json").write_text(json.dumps(manifest))
        record = build_msc6_examples._program_scope_record(
            options, dict(_PROVIDER_LABELS), [0x10010, 0x100FA],
        )
        assert record["required_function_addresses"] is None
        assert record["main_address"] is None
        assert "unavailable" in record["required_inventory_provenance"]

    def test_stale_exe_artifact_hash_is_inconsistent(self, tmp_path: Path) -> None:
        """A swapped executable cannot reuse recorded sidecar provenance."""
        options = self._stage(tmp_path)
        exe = tmp_path / "SIMPLE.EXE"
        mutated = bytearray(exe.read_bytes())
        mutated[-1] ^= 0xFF
        exe.write_bytes(bytes(mutated))
        record = build_msc6_examples._program_scope_record(
            options, dict(_PROVIDER_LABELS), [0x10010, 0x100FA],
        )
        assert record["required_function_addresses"] is None
        assert "inconsistent" in record["required_inventory_provenance"]

    def test_stale_map_artifact_hash_is_inconsistent(self, tmp_path: Path) -> None:
        options = self._stage(tmp_path)
        (tmp_path / "SIMPLE.MAP").write_text("foreign map\n", encoding="utf-8")
        record = build_msc6_examples._program_scope_record(
            options, dict(_PROVIDER_LABELS), [0x10010, 0x100FA],
        )
        assert record["required_function_addresses"] is None
        assert "inconsistent" in record["required_inventory_provenance"]

    def test_manifest_without_listing_binds_image_and_map(self, tmp_path: Path) -> None:
        """A Borland build produces no COD listing; image and map still bind it."""
        options = self._stage(tmp_path)
        (tmp_path / "SIMPLE.COD").unlink()
        manifest = json.loads((tmp_path / "SIMPLE.original.json").read_text())
        del manifest["build_artifacts"]["cod"]
        (tmp_path / "SIMPLE.original.json").write_text(json.dumps(manifest))
        record = build_msc6_examples._program_scope_record(
            options, dict(_PROVIDER_LABELS), [0x10010, 0x100FA],
        )
        assert record["main_address"] == 0x100FA
        assert record["required_function_addresses"] == [0x10010, 0x100FA]
        assert (
            record["required_inventory_provenance"]
            == "source_defined_functions@manifest_bound_build_artifacts"
        )

    def test_every_recorded_artifact_role_is_bound(self, tmp_path: Path) -> None:
        """An object file the build recorded is verified like the listing."""
        options = self._stage(tmp_path)
        obj = tmp_path / "SIMPLE.OBJ"
        obj.write_bytes(b"object")
        manifest = json.loads((tmp_path / "SIMPLE.original.json").read_text())
        manifest["build_artifacts"]["obj"] = {
            "path": str(obj),
            "sha256": hashlib.sha256(obj.read_bytes()).hexdigest(),
        }
        (tmp_path / "SIMPLE.original.json").write_text(json.dumps(manifest))
        record = build_msc6_examples._program_scope_record(
            options, dict(_PROVIDER_LABELS), [0x10010, 0x100FA],
        )
        assert record["required_function_addresses"] == [0x10010, 0x100FA]

        obj.write_bytes(b"foreign object")
        record = build_msc6_examples._program_scope_record(
            options, dict(_PROVIDER_LABELS), [0x10010, 0x100FA],
        )
        assert record["required_function_addresses"] is None
        assert record["required_inventory_provenance"] == "inconsistent: staged obj bytes differ from the recorded build"


@pytest.mark.parametrize("last_conditional", [True, False])
def test_fallback_discharge_uses_selected_final_function_attempt(last_conditional: bool) -> None:
    profile = _fallback_profile(
        functions=["sub_1000"],
        binding={"status": "bound", "kind": "result_propagating", "symbol": "sub_1000"},
        program_scope=_scope_record(main=0x1000, required=[0x1000], emitted=[0x1000]),
    )
    attempts = profile["fallback_rebuild"]["function_debug"]
    clean = attempts[0]
    conditional = [*clean[:3], {
        **clean[3], "returncode": 5, "tail_validation_status": "conditional", "conditional_premises": True,
    }]
    attempts[:] = [clean, conditional] if last_conditional else [conditional, clean]
    verdict = classify_roundtrip_verdict(_report_row(profile), "pointer_memory", 0)
    assert verdict.outcome is CoverageOutcome.PASSED
    assert verdict.scope is CoverageScope.FULL_PROGRAM
    assert verdict.proof is (ProofDischarge.CONDITIONAL if last_conditional else ProofDischarge.UNCONDITIONAL)
    assert verdict.full_program_accepted is (not last_conditional)
