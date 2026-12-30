"""Bounded MOO reads retain complete tests and the upstream decoder."""

import io
import struct

import pytest

from tools.dev import verify_borrow_real_mode as audit


def _chunk(tag: bytes, data: bytes) -> bytes:
    return tag + struct.pack("<I", len(data)) + data


def test_prefix_stops_exactly_after_requested_test():
    prefix = _chunk(b"MOO ", bytes(12)) + _chunk(b"NOTE", b"TEST") + _chunk(b"TEST", b"one")
    stream = io.BytesIO(prefix + _chunk(b"TEST", b"two"))
    assert audit._moo_prefix(stream, 1) == prefix
    assert stream.tell() == len(prefix)


@pytest.mark.parametrize("tail", [b"TES", b"TEST", _chunk(b"TEST", b"one")[:-1]])
def test_prefix_rejects_incomplete_chunk(tail):
    with pytest.raises(ValueError, match="truncated"):
        audit._moo_prefix(io.BytesIO(_chunk(b"MOO ", bytes(12)) + tail), 1)


@pytest.mark.parametrize("cpu", ["80286", "80386"])
def test_sample_matches_full_decoder(cpu):
    path = audit.CORPUS_ROOTS[cpu] / "00.MOO.gz"
    if not path.exists():
        pytest.skip("optional borrowed corpus unavailable")
    name, cases = audit.load_moo_cases(path)
    assert audit._load_sample(path, 2) == (name, cases[:2])


@pytest.mark.parametrize("limit", ["0", "-1"])
def test_invalid_sample_size_cannot_report_empty_success(monkeypatch, limit):
    monkeypatch.setattr("sys.argv", ["verify", "--limit-per-file", limit])
    with pytest.raises(SystemExit) as caught:
        audit._parse_args()
    assert caught.value.code == 2


@pytest.mark.parametrize(
    ("cpu", "opcode"),
    [("80286", "EC"), ("80286", "ED"), ("80286", "6C"), ("80286", "6D"),
     ("80386", "EC"), ("80386", "ED"), ("80386", "66ED"), ("80386", "676C")],
)
def test_unregistered_port_inputs_preserve_operand_width(cpu, opcode, tmp_path):
    path = audit.CORPUS_ROOTS[cpu] / f"{opcode}.MOO.gz"
    if not path.exists():
        pytest.skip("optional borrowed corpus unavailable")
    row = audit._verify_file((cpu, str(path), 1, str(tmp_path)))
    assert row["passed"] == 1, row["failures"]
    assert row["modeled_input_cases"] == 1
    assert row["input_port_model"] == "unregistered_all_ones"


def test_port_input_preserves_ah_and_refuses_wrong_expected_value():
    from inertia.frontend.x86_16 import verification_80286 as v

    # MOO records IP after the terminating HLT. This probe steps only IN.
    case = {
        "idx": 0, "name": "in al,dx", "bytes": [0xEC],
        "initial": {"regs": {"ax": 0x1234, "dx": 0x3456, "ip": 0x101, "cs": 0}, "ram": [[0x101, 0xEC]]},
        "final": {"regs": {"ax": 0x12FF, "ip": 0x103}, "ram": []},
    }
    project = v._make_project()
    assert v.verify_case(case, opcode="EC", project=project, execute_halt=False, allow_ip_relocation_retry=False).passed
    case["final"]["regs"]["ax"] = 0xFFFF
    failed = v.verify_case(case, opcode="EC", project=project, execute_halt=False, allow_ip_relocation_retry=False)
    assert not failed.passed and failed.mismatches
    assert failed.modeled_input


def test_input_model_leaves_symbolic_ports_and_explicit_devices_alone():
    from types import SimpleNamespace

    import claripy
    from angr.state_plugins.inspect import NO_OVERRIDE

    from inertia.frontend.x86_16 import verification_80286 as v

    result = v.CaseResult("EC", 0, "in", None, False)
    attrs = SimpleNamespace(dirty_name="x86g_dirtyhelper_IN", dirty_result=NO_OVERRIDE,
                            dirty_handler=None, dirty_args=(claripy.BVS("port", 16), claripy.BVV(8, 8)))
    state = SimpleNamespace(inspect=SimpleNamespace(attrs=attrs))
    v._model_unregistered_input(result, state)
    assert attrs.dirty_result is NO_OVERRIDE
    attrs.dirty_args = (claripy.BVV(42, 16), claripy.BVV(8, 8))
    attrs.dirty_handler = object()
    v._model_unregistered_input(result, state)
    assert attrs.dirty_result is NO_OVERRIDE
    attrs.dirty_handler = None
    attrs.dirty_result = device = claripy.BVV(42, 8)
    v._model_unregistered_input(result, state)
    assert attrs.dirty_result is device
    assert not result.modeled_input


@pytest.mark.parametrize("opcode,index", [("6723", 1), ("676623", 1), ("670FAD", 2), ("67660FAD", 2), ("670F9C", 2)])
def test_scaled_base_evidence_across_opcodes(opcode, index):
    path = audit.CORPUS_ROOTS["80386"] / f"{opcode}.MOO.gz"
    if not path.exists():
        pytest.skip("80386 corpus unavailable")
    case = audit._load_sample(path, index + 1)[1][index]
    evidence = audit.failure_evidence(case)
    assert evidence["group"] == "suppressed_index_scaled_base_observed"
    assert evidence["scale"] in (2, 4)
    assert evidence["offset"] != evidence["scaled_base_offset"]


def test_sib_evidence_requires_distinct_observed_address():
    case = {"bytes": [0x67, 0x23, 0x04, 0xA2], "initial": {"regs": {"edx": 3, "ds": 0}, "ram": [[3, 1]]}}
    assert audit.failure_evidence(case)["group"] == "other"
    case["initial"]["ram"] = [[12, 1]]
    assert audit.failure_evidence(case)["group"] == "suppressed_index_scaled_base_observed"
    case["bytes"][-1] = 0x82  # An actual index register.
    assert audit.failure_evidence(case)["group"] == "other"


def test_failure_groups_count_beyond_evidence_limit(tmp_path, monkeypatch):
    from inertia.frontend.x86_16.verification_80286 import CaseResult

    path = audit.CORPUS_ROOTS["80386"] / "6723.MOO.gz"
    if not path.exists():
        pytest.skip("80386 corpus unavailable")
    monkeypatch.setattr(audit, "MAX_FAILURE_EVIDENCE", 1)
    monkeypatch.setattr(
        audit, "verify_straightline_case_80386",
        lambda case, **kwargs: CaseResult(idx=case["idx"], opcode="6723", name="", hash="", passed=False),
    )
    row = audit._verify_file(("80386", str(path), 2, str(tmp_path)))
    assert row["failed"] == 2
    assert len(row["failures"]) == 1
    assert row["failure_groups"] == {"other": 1, "suppressed_index_scaled_base_observed": 1}
