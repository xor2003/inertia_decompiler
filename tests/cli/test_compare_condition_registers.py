"""Compare instruction effects only on identical native census inputs."""

import json
from copy import deepcopy

import pytest

from tools.dev.compare_condition_registers import main


def census():
    instruction = {"block": 1, "address": 1, "opcode": 143, "encoding": "98", "effects": {"ax": [65535, 65535]}}
    query = {
        "producer": 2, "branch": 4, "register": "ax", "size": 2, "writes": [1],
        "native_storage": "proven", "replay_storage": "proven",
    }
    function = {"start": 1, "end": 6, "complete": True, "instructions": [instruction], "queries": [query]}
    cell = {"binary_sha256": "a", "declared_sha256": "b", "functions": [function]}
    return {"scope": "native_full_write_hypothesis", "omit_writes": [], "cells": {"demo": cell}, "incomplete": []}


def run(tmp_path, before, after):
    paths = [tmp_path / name for name in ("before", "after", "delta")]
    for path, value in zip(paths[:2], (before, after), strict=True):
        path.write_text(json.dumps(value))
    status = main([str(paths[0]), str(paths[1]), "--out", str(paths[2])])
    return status, json.loads(paths[2].read_text())


def test_separate_mask_changes_from_lost_proofs(tmp_path):
    before = census()
    after = deepcopy(before)
    function = after["cells"]["demo"]["functions"][0]
    function["instructions"][0]["effects"]["ax"][0] = 255
    status, result = run(tmp_path, before, after)
    assert status == 0
    assert result["changed_by_opcode"] == {"143": 1}
    assert result["effects"][0]["address"] == 1
    function["queries"][0]["replay_storage"] = "unknown_refuse"
    status, result = run(tmp_path, before, after)
    assert status == 1
    assert result["lost_proofs"] == 1
    assert result["queries"][0]["branch"] == 4


@pytest.mark.parametrize("change", ["binary", "query", "instruction", "scope"])
def test_reject_unrelated_or_truncated_census(tmp_path, change):
    before = census()
    after = deepcopy(before)
    cell = after["cells"]["demo"]
    if change == "binary":
        cell["binary_sha256"] = "c"
    elif change == "query":
        cell["functions"][0]["queries"].clear()
    elif change == "scope":
        after["omit_writes"] = [1]
    else:
        cell["functions"][0]["instructions"][0]["encoding"] = "99"
    with pytest.raises(ValueError):
        run(tmp_path, before, after)


def test_incomplete_input_remains_visible(tmp_path):
    before = census()
    before["incomplete"].append("missing")
    status, result = run(tmp_path, before, before)
    assert status == 1
    assert result["incomplete"] == ["missing"]


def test_replay_redecodes_each_encoding_across_sites_without_claiming_query_results(tmp_path):
    data = census()
    rows = data["cells"]["demo"]["functions"][0]["instructions"]
    rows.append({**rows[0], "address": 2, "effects": {"ax": [255, 65535]}})
    source = tmp_path / "input.json"
    source.write_text(json.dumps(data))
    output = tmp_path / "delta.json"
    assert main([str(source), "--replay", "--out", str(output)]) == 0
    result = json.loads(output.read_text())
    assert result["instructions"] == 2
    assert result["unique_encodings"] == 1
    assert result["effects"][0]["after"]["effects"] == {"ax": [255, 65535]}
    assert len(result["effects"]) == 1
    assert "checked_queries" not in result


@pytest.mark.parametrize("encoding", ["", "66", "9899"])
def test_replay_requires_one_complete_instruction(tmp_path, encoding):
    data = census()
    data["cells"]["demo"]["functions"][0]["instructions"][0]["encoding"] = encoding
    source = tmp_path / "input.json"
    source.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        main([str(source), "--replay", "--out", str(tmp_path / "delta.json")])
