"""Native conditions can be tested without a C decompilation or a cached answer."""

import pytest

from inertia.cli.project_loading import _build_project_from_bytes
from tools.dev.repro_condition_registers import inspect_range


@pytest.mark.parametrize("callee", ["8b07", "8b3f"])
def test_call_effect_changes_only_the_surviving_copy(callee: str) -> None:
    # LEA AX,[BP-20]; MOV DI,AX; CALL; LEA AX,[BP-20]; CMP AX,DI; JE; RET; RET
    body = bytes.fromhex("8d46ec 8bf8 e80900 8d46ec 3bc7 7401 c3 c3")
    image = body + bytes.fromhex(callee + "c3")
    project = _build_project_from_bytes(image, base_addr=0x1000, entry_point=0x1000)
    report = inspect_range(project, 0x1000, 0x1000 + len(body))
    assert report["complete"]
    assert len(report["instructions"]) == 8
    ax, di = report["queries"]
    assert (ax["register"], di["register"]) == ("ax", "di")
    assert ax["producer"] == 0x100B and ax["branch"] == 0x100D
    assert ax["native_storage"] == "proven"
    assert di["native_storage"] == ("proven" if callee == "8b07" else "unknown_refuse")
    assert di["writes"] == [0x1003]
    assert di["preserved_calls"] == ([0x1005] if callee == "8b07" else [])


def test_truncated_range_retains_refusal() -> None:
    project = _build_project_from_bytes(bytes.fromhex("8d46ec c3"), base_addr=0x1000, entry_point=0x1000)
    report = inspect_range(project, 0x1000, 0x1002)
    assert not report["complete"]
    assert report["queries"] == []


def test_instruction_census_distinguishes_partial_writes_and_zero_idioms() -> None:
    project = _build_project_from_bytes(bytes.fromhex("b07f 31d2 c3"), base_addr=0x1000, entry_point=0x1000)
    report = inspect_range(project, 0x1000, 0x1005)
    assert report["queries"] == []
    low, clear, ret = report["instructions"]
    assert low["effects"]["ax"] == (0, 255)
    assert clear["effects"]["dx"] == (0, 65535)
    assert ret["address"] == 0x1004


def test_batch_keeps_unpaired_cells_visible(tmp_path) -> None:
    from tools.dev.repro_condition_registers import scan_matrix

    (tmp_path / "decl" / "only_decl").mkdir(parents=True)
    (tmp_path / "build" / "only_binary" / "case-000").mkdir(parents=True)
    result = scan_matrix(tmp_path)
    assert set(result["incomplete"]) == {"only_binary", "only_decl"}
    assert result["cells"] == {}


def test_missing_write_changes_one_operand_without_changing_native_input() -> None:
    body = bytes.fromhex("8d46ec 8bf8 e80900 8d46ec 3bc7 7401 c3 c3")
    project = _build_project_from_bytes(body + bytes.fromhex("8b07 c3"), base_addr=0x1000, entry_point=0x1000)
    report = inspect_range(project, 0x1000, 0x1000 + len(body), omit_writes=frozenset({0x1008}))
    ax, di = report["queries"]
    assert ax["writes"] == [0x1000, 0x1008]
    assert ax["native_storage"] == "proven"
    assert ax["replay_storage"] == "unknown_refuse"
    assert di["native_storage"] == di["replay_storage"] == "proven"

@pytest.mark.parametrize(("intervening", "expected"), [("", 0x1000), ("b001", None)])
def test_call_candidate_is_not_a_storage_proof(intervening, expected) -> None:
    """A partial write after a call kills even a hypothetical AX result."""
    after = bytes.fromhex(intervening + "3d0a00 7401 c3 c3")
    body = b"\xe8" + len(after).to_bytes(2, "little") + after
    image = body + bytes.fromhex("8b07 c3")
    project = _build_project_from_bytes(image, base_addr=0x1000, entry_point=0x1000)
    report = inspect_range(project, 0x1000, 0x1000 + len(body))
    query, = report["queries"]
    assert query["native_storage"] == query["replay_storage"] == "unknown_refuse"
    assert query["call_candidate"] == expected

@pytest.mark.parametrize(
    ("after", "view", "witness", "verdict"),
    [
        ("3d0a00 7401 c3 c3", "ax", 3, "used"),
        ("3c0a 7401 c3 c3", "al", 3, "used"),
        ("33c0 0bc0 7505 83fa01 7401 c3 c3", None, 3, "unused"),
    ],
)
def test_caller_witness_keeps_its_own_register_view(after, view, witness, verdict) -> None:
    """A later DX comparison cannot turn an AX clobber into an AX use."""
    from tools.dev.repro_condition_registers import attach_caller_uses

    tail = bytes.fromhex(after)
    body = b"\xe8" + len(tail).to_bytes(2, "little") + tail
    end = 0x1000 + len(body)
    image = body + bytes.fromhex("8b07 8b17 c3")
    project = _build_project_from_bytes(image, base_addr=0x1000, entry_point=0x1000)
    report = inspect_range(project, 0x1000, end)
    query, = report["queries"]
    attach_caller_uses(project, [report])
    assert query["caller_uses"] == []
    attach_caller_uses(project, [report, inspect_range(project, end, end + 5)])
    fact, = query["caller_uses"]
    assert fact["target"] == end
    assert fact["complete"]
    assert fact["view"] == view
    assert fact["witness"] == 0x1000 + witness
    assert fact["verdict"] == verdict
    assert query["native_storage"] == "unknown_refuse"
