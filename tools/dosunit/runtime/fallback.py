"""Layer: dosunit runtime validation.

Responsibility: route inconclusive function comparisons to concrete replay.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from enum import StrEnum
from pathlib import Path
from typing import Any

from tools.dosunit.catalog.generate import generate_vectors
from tools.dosunit.contracts.model import DosUnitError, stable_id
from tools.dosunit.runtime.runner import compare_vectors, record_oracle


class FunctionEvidence(StrEnum):
    """Strength or outcome of evidence gathered for one function pair."""

    BYTE_IDENTICAL = "byte_identical"
    PROVED = "proved"
    COUNTEREXAMPLE = "counterexample"
    TESTED = "tested"
    TEST_MISMATCH = "test_mismatch"
    INCONCLUSIVE = "inconclusive"


class ComparisonStatus(StrEnum):
    """Statuses serialized by the SSA comparator and replay runner."""

    PASSED = "passed"
    FAILED = "failed"
    REFUSED = "refused"


def verify_inconclusive_functions(
    *,
    comparison: dict[str, Any],
    functions_catalog: dict[str, Any],
    candidate_catalog: dict[str, Any],
    mapping: dict[str, Any],
    oracle_path: Path,
    candidate_path: Path,
    kvikdos_path: Path | None,
    vectors_per_generator: int,
    solver_timeout_ms: int,
    seed: int,
) -> dict[str, Any]:
    """Replay the ordered portfolio for function pairs lacking whole-function proof."""
    if vectors_per_generator < 1:
        raise DosUnitError("runtime vectors per generator must be positive")

    parts = _rows_by_function(comparison["results"])
    regions = _rows_by_function(comparison.get("region_equality", {}).get("results", []))
    pending: list[dict[str, Any]] = []
    functions: dict[str, dict[str, Any]] = {}
    for function in functions_catalog["functions"]:
        function_id = function["id"]
        verdict = _proof_evidence(parts[function_id], regions[function_id])
        functions[function_id] = {
            "function": function_id, "evidence": verdict, "tests": 0, "refused_tests": 0,
        }
        if verdict is FunctionEvidence.INCONCLUSIVE:
            pending.append(function)

    generation = generate_vectors(
        functions_catalog={**functions_catalog, "functions": pending},
        exe_path=oracle_path,
        strategy="auto",
        max_vectors_per_function=vectors_per_generator,
        solver_timeout_ms=solver_timeout_ms,
        seed=seed,
    ) if pending else None
    replay = []
    if generation is not None:
        for tier, strategies in (("z3", {"reachable-edge", "signedness"}), ("legacy", {"entry", "edge"}),
                                 ("fuzz", {"fuzz"})):
            vectors = [
                vector for vector in generation["vectors"]
                if vector["source"]["portfolio"][0]["strategy"] in strategies
                and functions[vector["function"]["id"]]["evidence"] is not FunctionEvidence.TEST_MISMATCH
            ]
            if not vectors:
                continue
            oracle = record_oracle(
                {"vectors": vectors}, backend="kvikdos", exe_path=oracle_path,
                functions_catalog=functions_catalog, kvikdos_path=kvikdos_path,
            )
            observed = [vector for vector in oracle["vectors"] if "expected" in vector]
            tested = compare_vectors(
                {"vectors": observed}, backend="kvikdos", candidate_path=candidate_path,
                functions_catalog=candidate_catalog, mapping_document=mapping, kvikdos_path=kvikdos_path,
            )
            _record_replay(functions, vectors, oracle["results"], tested["results"])
            replay.append({"tier": tier, "oracle": oracle, "candidate": tested})

    counts = Counter(result["evidence"] for result in functions.values())
    accepted = sum(counts[evidence] for evidence in (FunctionEvidence.BYTE_IDENTICAL, FunctionEvidence.PROVED,
                                                     FunctionEvidence.TESTED))
    document = {
        "schema": "dosunit.runtime_fallback.v1", "comparison_id": comparison["id"],
        "summary": {"passed": len(functions) > 0 and accepted == len(functions), "functions": len(functions),
                    "evidence": {evidence: counts[evidence] for evidence in FunctionEvidence}},
        "functions": list(functions.values()), "generation": generation, "replay": replay,
    }
    return {**document, "id": stable_id("runtime-fallback", document)}


def _rows_by_function(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Index comparator rows by their original function ID."""
    result: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        function_id = row.get("function", {}).get("id")
        if function_id is not None:
            result[function_id].append(row)
    return result


def _proof_evidence(parts: list[dict[str, Any]], regions: list[dict[str, Any]]) -> FunctionEvidence:
    """Require a whole-function identity or region proof before skipping replay."""
    if any(ComparisonStatus(row["status"]) is ComparisonStatus.FAILED for row in [*parts, *regions]):
        return FunctionEvidence.COUNTEREXAMPLE
    if any(ComparisonStatus(row["status"]) is ComparisonStatus.PASSED and row["reason"] == "binary_equal"
           for row in parts):
        return FunctionEvidence.BYTE_IDENTICAL
    if any(ComparisonStatus(row["status"]) is ComparisonStatus.PASSED for row in regions):
        return FunctionEvidence.PROVED
    return FunctionEvidence.INCONCLUSIVE


def _record_replay(
    functions: dict[str, dict[str, Any]], vectors: list[dict[str, Any]],
    oracle: list[dict[str, Any]], candidate: list[dict[str, Any]],
) -> None:
    """Accumulate completed tests and preserve every refusal or observed difference."""
    oracle_status = {row["vector_id"]: ComparisonStatus(row["status"]) for row in oracle}
    candidate_status = {row["vector_id"]: ComparisonStatus(row["status"]) for row in candidate}
    for vector in vectors:
        result = functions[vector["function"]["id"]]
        vector_id = vector["id"]
        status = candidate_status[vector_id] if oracle_status[vector_id] is ComparisonStatus.PASSED else ComparisonStatus.REFUSED
        if status is ComparisonStatus.REFUSED:
            result["refused_tests"] += 1
            if result["evidence"] is not FunctionEvidence.TEST_MISMATCH:
                result["evidence"] = FunctionEvidence.INCONCLUSIVE
            continue
        result["tests"] += 1
        if status is ComparisonStatus.FAILED:
            result["evidence"] = FunctionEvidence.TEST_MISMATCH
        elif result["evidence"] is FunctionEvidence.INCONCLUSIVE and result["refused_tests"] == 0:
            result["evidence"] = FunctionEvidence.TESTED
