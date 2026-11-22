"""Tests for the borrowed fuzzasm-style seeded vector generation strategy.

The ``fuzz`` strategy in tools/dosunit/catalog/generate.py borrows Exhume
tools/fuzzasm.py's input model (MIT): seeded edge+random register assignments,
flags fuzzed with trap/interrupt/reserved bits held legal, sp and segment bases
never fuzzed, deterministic per-function RNG.
"""

from __future__ import annotations

from tools.dosunit.catalog.generate import FUZZ_BASE_FLAGS, FUZZ_CHANNELS, FUZZ_EDGE16, generate_vectors


def _catalog(*function_ids: str) -> dict:
    """Build a minimal functions catalog with one function per given id."""
    functions = [
        {
            "id": function_id,
            "names": [function_id.rsplit(":", 1)[-1]],
            "entry": {
                "kind": "module_relative",
                "segment": "seg000",
                "segment_para": "0x1000",
                "offset": "0x0020",
            },
            "return_kind": "near",
            "sources": ["fixture"],
            "confidence": "medium",
            "size": 4,
            "safe_traps": [],
        }
        for function_id in function_ids
    ]
    return {
        "schema": "dosunit.functions.v1",
        "id": "functions:test",
        "module": "demo.exe",
        "program_kind": "mz_exe",
        "functions": functions,
        "diagnostics": [],
    }


def _flags(vector: dict) -> int:
    """Return the vector's input flags as an int."""
    return int(vector["pre"]["regs"]["flags"], 16)


def test_fuzz_deterministic_same_seed():
    """Same seed and catalog produce byte-identical documents."""
    catalog = _catalog("demo.exe:leaf")
    first = generate_vectors(functions_catalog=catalog, strategy="fuzz", max_vectors_per_function=40, seed=7)
    second = generate_vectors(functions_catalog=catalog, strategy="fuzz", max_vectors_per_function=40, seed=7)
    assert first == second
    assert first["id"] == second["id"]


def test_fuzz_different_seed_differs():
    """A different seed changes the generated assignments but not the shape."""
    catalog = _catalog("demo.exe:leaf")
    first = generate_vectors(functions_catalog=catalog, strategy="fuzz", max_vectors_per_function=40, seed=1)
    second = generate_vectors(functions_catalog=catalog, strategy="fuzz", max_vectors_per_function=40, seed=2)
    assert [v["pre"]["regs"] for v in first["vectors"]] != [v["pre"]["regs"] for v in second["vectors"]]
    assert len(first["vectors"]) == len(second["vectors"]) == 40
    assert first["counters"]["fuzz_seed"] == 1
    assert second["counters"]["fuzz_seed"] == 2


def test_fuzz_edge_coverage_complete():
    """Every register channel sees every edge value inside the edge phase."""
    catalog = _catalog("demo.exe:leaf")
    generated = generate_vectors(functions_catalog=catalog, strategy="fuzz", max_vectors_per_function=200, seed=1)
    edged = [v["source"]["fuzz"] for v in generated["vectors"] if v["source"]["fuzz"]["kind"] == "edge"]
    for reg, edges in FUZZ_CHANNELS:
        seen = {case["edged_value"] for case in edged if case["edged_register"] == reg}
        expected = {f"0x{value:04x}" for value in edges}
        assert seen == expected, f"channel {reg}: missing {expected - seen}"
    assert generated["counters"]["fuzz_edge_cases"] == len(edged)
    assert generated["counters"]["fuzz_random_cases"] == 200 - len(edged)


def test_fuzz_respects_cap():
    """The per-function cap bounds emitted vectors exactly."""
    catalog = _catalog("demo.exe:a", "demo.exe:b")
    generated = generate_vectors(functions_catalog=catalog, strategy="fuzz", max_vectors_per_function=9, seed=1)
    assert generated["counters"]["vectors_emitted"] == 18
    for name in ("a", "b"):
        assert sum(1 for v in generated["vectors"] if v["function"]["name"] == name) == 9


def test_fuzz_per_function_rng_independent():
    """Different functions get different fills under the same seed."""
    catalog = _catalog("demo.exe:a", "demo.exe:b")
    generated = generate_vectors(functions_catalog=catalog, strategy="fuzz", max_vectors_per_function=10, seed=1)
    regs_a = [tuple(sorted(v["pre"]["regs"].items())) for v in generated["vectors"] if v["function"]["name"] == "a"]
    regs_b = [tuple(sorted(v["pre"]["regs"].items())) for v in generated["vectors"] if v["function"]["name"] == "b"]
    assert regs_a != regs_b


def test_fuzz_never_touches_sp_or_sregs():
    """sp keeps the entry seed and segment bases stay auto on every case."""
    catalog = _catalog("demo.exe:leaf")
    generated = generate_vectors(functions_catalog=catalog, strategy="fuzz", max_vectors_per_function=100, seed=1)
    for vector in generated["vectors"]:
        assert vector["pre"]["regs"]["sp"] == "0xff00"
        assert vector["pre"]["sregs"] == {"cs": "0x1000", "ds": "auto", "es": "auto", "ss": "auto"}
        assert "ip" not in vector["pre"]["regs"]


def test_fuzz_flags_legal():
    """Every case's input flags have bit1+IF set and TF/NT/IOPL clear."""
    catalog = _catalog("demo.exe:leaf")
    generated = generate_vectors(functions_catalog=catalog, strategy="fuzz", max_vectors_per_function=100, seed=1)
    assert generated["vectors"]
    for vector in generated["vectors"]:
        flags = _flags(vector)
        assert flags & FUZZ_BASE_FLAGS == FUZZ_BASE_FLAGS
        assert flags & 0x0100 == 0, f"TF set in {vector['id']}"
        assert flags & 0x3000 == 0, f"IOPL set in {vector['id']}"
        assert flags & 0x4000 == 0, f"NT set in {vector['id']}"


def test_fuzz_flag_edge_cases_exercise_df():
    """The flags edge phase emits a DF-set case and an all-status-bits case."""
    catalog = _catalog("demo.exe:leaf")
    generated = generate_vectors(functions_catalog=catalog, strategy="fuzz", max_vectors_per_function=200, seed=1)
    flag_edges = [
        v for v in generated["vectors"] if v["source"]["fuzz"]["edged_register"] == "flags"
    ]
    assert {v["source"]["fuzz"]["edged_value"] for v in flag_edges} == {"0x0000", "0x0400", "0x0cd5"}
    assert any(_flags(v) & 0x0400 for v in flag_edges), "expected a DF=1 case"


def test_fuzz_source_provenance():
    """Fuzz vectors carry seed/case provenance instead of a solver block."""
    catalog = _catalog("demo.exe:leaf")
    generated = generate_vectors(functions_catalog=catalog, strategy="fuzz", max_vectors_per_function=5, seed=3)
    vector = generated["vectors"][0]
    assert vector["source"]["kind"] == "fuzz"
    assert vector["source"]["origin"] == "exhume_fuzzasm_borrowed"
    assert "solver" not in vector["source"]
    assert vector["source"]["fuzz"]["seed"] == 3
    assert vector["source"]["fuzz"]["case"] == 0
    assert vector["id"].startswith("vector:")


def test_fuzz_full_edge_coverage_constant():
    """Sanity: FUZZ_EDGE16 still contains the Exhume-borrowed boundary values."""
    assert {0x0000, 0x0001, 0xFFFF, 0x7FFF, 0x8000} <= set(FUZZ_EDGE16)
