"""Tests for bounded entry-to-target path-vector generation.

Layer: Tests.
Responsibility: cover generate_path_vectors reachable-edge and signedness
strategies against synthetic MZ fixtures: prefix-dependent inputs, competing
edge outcomes, typed unsupported/timeout/unreachable distinctions, cap
accounting, and sign-bit divergence witnesses.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.fixtures.mz import _mz_exe
from tools.dosunit.catalog.path_vectors import generate_path_vectors

pytestmark = [pytest.mark.dosunit, pytest.mark.ssa_z3]


def _catalog(fid: str = "demo.exe:fn", name: str = "fn", offset: int = 0x200, size: int = 0x40):
    return {
        "schema": "dosunit.functions.v1",
        "id": "functions:test",
        "module": "demo.exe",
        "program_kind": "mz_exe",
        "functions": [
            {
                "id": fid,
                "names": [name],
                "entry": {
                    "kind": "module_relative",
                    "segment": "seg000",
                    "segment_para": "0x0000",
                    "offset": f"{offset:#06x}",
                },
                "return_kind": "near",
                "sources": ["fixture"],
                "confidence": "medium",
                "size": size,
                "safe_traps": [],
            }
        ],
        "diagnostics": [],
    }


def _exe(tmp_path: Path, image: bytes) -> Path:
    exe = tmp_path / "demo.exe"
    exe.write_bytes(_mz_exe(image))
    return exe


def _coverage(vector):
    return vector["source"]["coverage"]


def test_reachable_edge_solves_prefix_dependent_input(tmp_path: Path):
    # mov bx, ax; cmp bx, 4; jb +1; ret; ret — the branch input is genuinely
    # dependent: bx is not a solver input, ax is.
    image = bytearray(0x240)
    image[0x200:0x208] = b"\x8b\xd8\x83\xfb\x04\x72\x01\xc3\xc3"
    generated = generate_path_vectors(
        functions_catalog=_catalog(size=0x10),
        exe_path=_exe(tmp_path, bytes(image)),
        strategy="reachable-edge",
        max_vectors_per_function=4,
    )

    assert generated["schema"] == "dosunit.generation.v1"
    assert generated["counters"]["vectors_emitted"] == 2
    taken = next(v for v in generated["vectors"] if _coverage(v)["label"] == "taken")
    fallthrough = next(v for v in generated["vectors"] if _coverage(v)["label"] == "fallthrough")
    assert int(taken["pre"]["regs"]["ax"], 16) < 4
    assert int(fallthrough["pre"]["regs"]["ax"], 16) >= 4
    assert _coverage(taken)["binary"] == "oracle"
    assert _coverage(taken)["verification"] == "solver_model"
    assert _coverage(taken)["replayed"] is False


def test_reachable_edge_requires_full_supported_prefix(tmp_path: Path):
    # cmp cx, 5; jae exit; cmp ax, 0x10; je hit; ret; hit: ret
    # The second site is only reachable when cx <u 5, and both outcomes of it
    # must carry that prefix constraint.
    image = bytearray(0x240)
    image[0x200:0x20C] = bytes.fromhex("83f9057304") + bytes.fromhex("3d10007401c3c3")
    generated = generate_path_vectors(
        functions_catalog=_catalog(size=0x10),
        exe_path=_exe(tmp_path, bytes(image)),
        strategy="reachable-edge",
        max_vectors_per_function=8,
    )

    assert generated["counters"]["vectors_emitted"] >= 4
    inner = [
        v for v in generated["vectors"]
        if _coverage(v)["from"]["ip"] == "0x0208"
    ]
    assert {(_coverage(v)["label"]) for v in inner} == {"taken", "fallthrough"}
    for vector in inner:
        assert int(vector["pre"]["regs"]["cx"], 16) < 5
    taken = next(v for v in inner if _coverage(v)["label"] == "taken")
    assert int(taken["pre"]["regs"]["ax"], 16) == 0x10
    assert _coverage(taken)["prefix_constraints"] == 1


def test_reachable_edge_competing_outcomes_cover_both(tmp_path: Path):
    # cmp ax, 0x1234; je +1; ret; ret — identical to the existing local-edge
    # fixture but solved through the path engine.
    image = bytearray(0x240)
    image[0x200:0x206] = b"\x3d\x34\x12\x74\x01\xc3"
    generated = generate_path_vectors(
        functions_catalog=_catalog(size=6),
        exe_path=_exe(tmp_path, bytes(image)),
        strategy="reachable-edge",
        max_vectors_per_function=4,
    )

    assert generated["counters"]["vectors_emitted"] == 2
    axes = [int(v["pre"]["regs"]["ax"], 16) for v in generated["vectors"]]
    assert any(ax == 0x1234 for ax in axes)
    assert any(ax != 0x1234 for ax in axes)


def test_unsupported_and_memory_paths_refuse_typed(tmp_path: Path):
    # call +1 terminates the only path honestly; cmp [0x300], imm reads memory.
    image = bytearray(0x280)
    image[0x200:0x209] = b"\xe8\x01\x00\xc3" + b"\x3d\x01\x00\x74\x01\xc3"
    image[0x240:0x247] = b"\x83\x3e\x00\x03\x00\x74\x01"
    catalog = _catalog(size=0x10)
    catalog["functions"].append(
        {
            "id": "demo.exe:memfn",
            "names": ["memfn"],
            "entry": {"kind": "module_relative", "segment": "seg000", "segment_para": "0x0000", "offset": "0x0240"},
            "return_kind": "near",
            "sources": ["fixture"],
            "confidence": "medium",
            "size": 7,
            "safe_traps": [],
        }
    )
    generated = generate_path_vectors(
        functions_catalog=catalog,
        exe_path=_exe(tmp_path, bytes(image)),
        strategy="reachable-edge",
        max_vectors_per_function=4,
    )

    reasons = generated["counters"]["refusals_by_reason"]
    assert reasons["call_unmodeled"] >= 1
    assert reasons["unbounded_memory"] >= 1
    assert generated["counters"]["vectors_emitted"] == 0


def test_indirect_control_refuses_typed(tmp_path: Path):
    image = bytearray(0x240)
    image[0x200:0x202] = b"\xff\xe0"  # jmp ax
    generated = generate_path_vectors(
        functions_catalog=_catalog(size=4),
        exe_path=_exe(tmp_path, bytes(image)),
        strategy="reachable-edge",
        max_vectors_per_function=4,
    )

    assert generated["counters"]["refusals_by_reason"]["unbounded_indirect_control"] == 1
    assert generated["counters"]["vectors_emitted"] == 0


def test_unreachable_edge_reports_typed_refusal(tmp_path: Path):
    # cmp ax, ax; jne +1; ret; ret — the taken edge is provably unreachable.
    image = bytearray(0x240)
    image[0x200:0x206] = b"\x3b\xc0\x75\x01\xc3\xc3"
    generated = generate_path_vectors(
        functions_catalog=_catalog(size=6),
        exe_path=_exe(tmp_path, bytes(image)),
        strategy="reachable-edge",
        max_vectors_per_function=4,
    )

    assert generated["counters"]["vectors_emitted"] == 1
    unreachable = [r for r in generated["refusals"] if r["reason"] == "unreachable"]
    assert len(unreachable) == 1
    assert unreachable[0]["detail"]["label"] == "taken"


def test_timeout_is_a_distinct_typed_refusal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    image = bytearray(0x240)
    image[0x200:0x206] = b"\x3d\x34\x12\x74\x01\xc3"
    import z3

    monkeypatch.setattr(z3.Solver, "check", lambda self: z3.unknown)
    generated = generate_path_vectors(
        functions_catalog=_catalog(size=6),
        exe_path=_exe(tmp_path, bytes(image)),
        strategy="reachable-edge",
        max_vectors_per_function=4,
    )

    assert generated["counters"]["refusals_by_reason"]["timeout"] == 2
    assert generated["counters"]["vectors_emitted"] == 0


def test_per_function_cap_omits_obligations_typed(tmp_path: Path):
    # Two branch sites; a cap of 1 vector must omit the rest with a typed
    # obligation_omitted refusal, never a silent skip.
    image = bytearray(0x240)
    image[0x200:0x20C] = bytes.fromhex("83f9057304") + bytes.fromhex("3d10007401c3c3")
    generated = generate_path_vectors(
        functions_catalog=_catalog(size=0x10),
        exe_path=_exe(tmp_path, bytes(image)),
        strategy="reachable-edge",
        max_vectors_per_function=1,
    )

    assert generated["counters"]["vectors_emitted"] == 1
    assert generated["counters"]["refusals_by_reason"]["obligation_omitted"] >= 1


@pytest.mark.parametrize("jump_opcode", [0x72, 0x7C], ids=["unsigned-jb", "signed-jl"])
def test_signedness_witness_diverges_only_under_reachable_prefix(tmp_path: Path, jump_opcode: int):
    # The second comparison is reachable only with cx <u 5. A signed_only
    # witness must carry a sign-bit ax and satisfy that prefix for either jcc.
    image = bytearray(0x240)
    image[0x200:0x20C] = bytes.fromhex("83f90573063d0100") + bytes([jump_opcode]) + bytes.fromhex("01c3c3")
    generated = generate_path_vectors(
        functions_catalog=_catalog(size=0x10),
        exe_path=_exe(tmp_path, bytes(image)),
        strategy="signedness",
        max_vectors_per_function=8,
    )

    signed_only = [v for v in generated["vectors"] if _coverage(v)["label"] == "signed_only"]
    assert signed_only, "expected a signed-divergence witness"
    vector = signed_only[0]
    ax = int(vector["pre"]["regs"]["ax"], 16)
    assert ax >= 0x8000  # sign-bit witness: signed-below but not unsigned-below
    assert int(vector["pre"]["regs"]["cx"], 16) < 5  # reachable prefix holds
    coverage = _coverage(vector)
    assert coverage["kind"] == "signedness"
    assert coverage["verification"] == "solver_model"
    assert coverage["replayed"] is False
    assert "unsigned_predicate" in coverage and "signed_predicate" in coverage


def test_signedness_refuses_predicates_without_signed_distinction(tmp_path: Path):
    # je has no signed/unsigned divergence; test sites are not comparisons.
    image = bytearray(0x240)
    image[0x200:0x206] = b"\x3d\x34\x12\x74\x01\xc3"
    image[0x206:0x20B] = b"\x85\xc0\x74\x01\xc3"  # unreachable tail, fine
    generated = generate_path_vectors(
        functions_catalog=_catalog(size=6),
        exe_path=_exe(tmp_path, bytes(image)),
        strategy="signedness",
        max_vectors_per_function=4,
    )

    assert generated["counters"]["refusals_by_reason"]["no_signed_divergence"] >= 1
    assert generated["counters"]["vectors_emitted"] == 0


def test_stack_ambiguous_pop_reports_typed(tmp_path: Path):
    image = bytearray(0x240)
    image[0x200:0x202] = b"\x58\xc3"  # pop ax; ret — entry stack slot unproven
    generated = generate_path_vectors(
        functions_catalog=_catalog(size=4),
        exe_path=_exe(tmp_path, bytes(image)),
        strategy="reachable-edge",
        max_vectors_per_function=4,
    )

    assert generated["counters"]["refusals_by_reason"]["stack_ambiguous"] >= 1


def test_push_pop_depth_model_reaches_branch(tmp_path: Path):
    # push 4; pop bx; cmp bx, 5; je +1; ret; ret — depth-slot tracking makes the
    # taken edge provably unreachable and the fallthrough SAT with any inputs.
    image = bytearray(0x240)
    image[0x200:0x20A] = b"\x68\x04\x00\x5b\x83\xfb\x05\x74\x01\xc3"
    generated = generate_path_vectors(
        functions_catalog=_catalog(size=0x10),
        exe_path=_exe(tmp_path, bytes(image)),
        strategy="reachable-edge",
        max_vectors_per_function=4,
    )

    assert generated["counters"]["vectors_emitted"] == 1
    assert generated["counters"]["refusals_by_reason"]["unreachable"] == 1


def test_unknown_strategy_and_missing_exe_refuse(tmp_path: Path):
    catalog = _catalog()
    bad_strategy = generate_path_vectors(
        functions_catalog=catalog,
        exe_path=_exe(tmp_path, b"\x90" * 0x40),
        strategy="bogus",
        max_vectors_per_function=1,
    )
    assert bad_strategy["counters"]["refusals_by_reason"] == {"unsupported_ir": 1}
    assert bad_strategy["strategy"] == "bogus"

    no_exe = generate_path_vectors(
        functions_catalog=catalog,
        exe_path=None,
        strategy="reachable-edge",
        max_vectors_per_function=1,
    )
    assert no_exe["counters"]["refusals_by_reason"] == {"unsupported_ir": 1}
    assert no_exe["vectors"] == []
