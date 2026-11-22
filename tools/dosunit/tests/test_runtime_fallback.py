"""Regression tests for the proof-to-replay route and generator order."""

from pathlib import Path

import pytest
from pytest import MonkeyPatch

from tools.dosunit.catalog import generate
from tools.dosunit.contracts.model import normalize_vector
from tools.dosunit.runtime import fallback

pytestmark = pytest.mark.dosunit


def test_auto_portfolio_deduplicates_inputs_and_retains_goals(monkeypatch: MonkeyPatch) -> None:
    actual_generate = generate.generate_vectors
    strategies = []

    def generation(**kwargs):
        strategy = kwargs["strategy"]
        if strategy == "auto":
            return actual_generate(**kwargs)
        strategies.append(strategy)
        regs = {"ax": {"reachable-edge": 1, "signedness": 1, "entry": 0, "edge": 2, "fuzz": 3}[strategy]}
        vector = normalize_vector({"pre": {"regs": regs}, "source": {"origin": strategy}})
        return {"vectors": [vector], "refusals": [], "counters": {"vectors_emitted": 1}}

    monkeypatch.setattr(generate, "generate_vectors", generation)
    report = generate.generate_vectors(functions_catalog={}, strategy="auto")
    assert strategies == ["reachable-edge", "signedness", "entry", "edge", "fuzz"]
    assert len(report["vectors"]) == 4
    assert [goal["strategy"] for goal in report["vectors"][0]["source"]["portfolio"]] == strategies[:2]
    assert list(report["counters"]["generators"]) == strategies


def test_runtime_proof_triage_and_early_mismatch(monkeypatch: MonkeyPatch) -> None:
    functions = [{"id": name} for name in ("identical", "region", "different", "complex", "leaf", "refused")]

    def row(function: str, status: str, reason: str = "solver") -> dict:
        return {"function": {"id": function}, "status": status, "reason": reason}

    comparison = {
        "id": "compare:sample",
        "results": [row("identical", "passed", "binary_equal"), row("different", "failed"),
                    row("complex", "refused"), row("leaf", "passed", "block_binary_equal")],
        "region_equality": {"results": [row("region", "passed"), row("different", "passed")]},
    }
    executed = []

    def generation(**kwargs):
        assert kwargs["strategy"] == "auto"
        assert kwargs["functions_catalog"]["functions"] == functions[3:]
        vectors = [
            {"id": f"{strategy}:{name}", "function": {"id": name},
             "source": {"portfolio": [{"strategy": strategy}]}}
            for strategy in ("reachable-edge", "entry", "fuzz") for name in ("complex", "leaf", "refused")
        ]
        return {"vectors": vectors}

    def record(document, **kwargs):
        assert kwargs["backend"] == "kvikdos"
        vectors = document["vectors"]
        executed.extend(vector["id"] for vector in vectors)
        refused = "entry:refused"
        return {
            "vectors": [{**vector, "expected": {}} if vector["id"] != refused else vector for vector in vectors],
            "results": [{"vector_id": vector["id"], "status": "refused" if vector["id"] == refused else "passed"}
                        for vector in vectors],
        }

    def compare(document, **kwargs):
        assert kwargs["backend"] == "kvikdos"
        return {"results": [{"vector_id": vector["id"],
                             "status": "failed" if vector["id"] == "entry:complex" else "passed"}
                            for vector in document["vectors"]]}

    monkeypatch.setattr(fallback, "generate_vectors", generation)
    monkeypatch.setattr(fallback, "record_oracle", record)
    monkeypatch.setattr(fallback, "compare_vectors", compare)
    report = fallback.verify_inconclusive_functions(
        comparison=comparison, functions_catalog={"functions": functions}, candidate_catalog={}, mapping={},
        oracle_path=Path("original.exe"), candidate_path=Path("rebuilt.exe"), kvikdos_path=None,
        vectors_per_generator=2, solver_timeout_ms=50, seed=7,
    )
    assert [item["evidence"] for item in report["functions"]] == [
        "byte_identical", "proved", "counterexample", "test_mismatch", "tested", "inconclusive",
    ]
    assert [result["tier"] for result in report["replay"]] == ["z3", "legacy", "fuzz"]
    assert "fuzz:complex" not in executed
    assert "fuzz:leaf" in executed
    assert not report["summary"]["passed"]
