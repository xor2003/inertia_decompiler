"""Authenticate explicit data windows in a captured native extent."""

import hashlib
import json

import pytest

from tools.compiler_toolchain import declared_entry_capture as capture

pytestmark = pytest.mark.compiler_toolchain


@pytest.mark.parametrize("mode", ["embedded", "changed", "partial"])
def test_observed_window_matches_the_native_extent(tmp_path, mode):
    """Matching embedded data is a read premise. A replacement or straddle must fail."""
    extent = capture.EntryExtent("main", 3, 8)
    window = capture.DataSpan("main", 6, 3 if mode == "partial" else 2)
    plan = capture.CapturePlan(tmp_path / "sample.exe", tmp_path, "SAMPLE", extent, (), (window,))
    module = bytes.fromhex("e80000eb03004200c3")
    memory = bytearray(1 << 20)
    memory[0x1000:0x1000 + len(module)] = module
    memory[0x2000] = 3
    if mode == "changed":
        memory[0x1006] ^= 1
    phase = tmp_path / "main"
    phase.mkdir()
    (phase / "memory.bin").write_bytes(memory)
    record = {
        "identities": {}, "memory_sha256": hashlib.sha256(memory).hexdigest(), "eip": 3,
        "segments": {"cs": 0x100, "ss": 0x200, "ds": 0, "es": 0, "fs": 0, "gs": 0},
        "registers": dict.fromkeys(["eax", "ebx", "ecx", "edx", "esp", "ebp", "esi", "edi"], 0),
    }
    (phase / "capture.json").write_text(json.dumps(record))

    def read_entry():
        return capture._entry_spec(plan, module, module, 0x1000, "a" * 64, {}, extent,
                                   arguments=False, code_segment=0x100)

    if mode == "embedded":
        data = read_entry().memory[-1]
        assert (data.address, data.data) == (0x1006, b"\x42\x00")
    else:
        with pytest.raises(ValueError, match="image bytes differ" if mode == "changed" else "straddles the native extent"):
            read_entry()


@pytest.mark.parametrize("bad", ["mixed", "swapped", "missing", "ok"])
def test_repeat_capture_requires_ordered_visits_from_one_run(tmp_path, bad):
    """Never publish a stale tail or swapped visits after an interrupted run."""
    main = capture.EntryExtent("main", 3, 8)
    callee = capture.EntryExtent("callee_a", 10, 20)
    plan = capture.CapturePlan(tmp_path / "sample.exe", tmp_path, "SAMPLE", main, (callee,), callee_visits=2)
    for name in ("initial", "main", "callee_a", "callee_a-2"):
        (tmp_path / name).mkdir()
        record = {"run": "one", "phase": name}
        if name == "callee_a-2":
            if bad == "mixed":
                record["run"] = "two"
            if bad == "swapped":
                record["phase"] = "callee_a"
            if bad == "missing":
                del record["run"]
        (tmp_path / name / "capture.json").write_text(json.dumps(record))
    if bad == "ok":
        capture.verify_capture_sequence(plan)
    else:
        with pytest.raises(ValueError, match="capture sequence"):
            capture.verify_capture_sequence(plan)


@pytest.mark.parametrize("visits,count", [(0, 1), (-1, 1), (2, 0), (2, 2)])
def test_repeat_capture_requires_one_callee(tmp_path, visits, count):
    entry = capture.EntryExtent("main", 3, 8)
    with pytest.raises(ValueError):
        capture.CapturePlan(tmp_path / "sample.exe", tmp_path, "SAMPLE", entry, (entry,) * count, callee_visits=visits)


def test_repeated_entry_reads_the_selected_stack_and_keeps_shared_data_window(tmp_path):
    """A later visit must use its own argument and the original callee's data specification."""
    callee = capture.EntryExtent("callee_3", 3, 8)
    span = capture.DataSpan("callee_3", 6, 2)
    plan = capture.CapturePlan(tmp_path / "sample.exe", tmp_path, "SAMPLE", capture.EntryExtent("main", 0, 3),
                               (callee,), (span,), callee_visits=2)
    module = bytes.fromhex("e80000eb03004200c3")
    for visit, name in enumerate(("callee_3", "callee_3-2"), 1):
        folder = tmp_path / name
        folder.mkdir()
        memory = bytearray(1 << 20)
        memory[0x1000:0x1000 + len(module)] = module
        memory[0x2000] = 3
        memory[0x2002] = visit
        record = {
            "identities": {}, "memory_sha256": hashlib.sha256(memory).hexdigest(), "eip": 3,
            "segments": {"cs": 0x100, "ss": 0x200, "ds": 0, "es": 0, "fs": 0, "gs": 0},
            "registers": dict.fromkeys(["eax", "ebx", "ecx", "edx", "esp", "ebp", "esi", "edi"], 0),
        }
        (folder / "memory.bin").write_bytes(memory)
        (folder / "capture.json").write_text(json.dumps(record))
    entry = capture._entry_spec(plan, module, module, 0x1000, "a" * 64, {}, callee,
                                arguments=True, code_segment=0x100, visit=2)
    assert [(part.address, part.data) for part in entry.memory] == [
        (0x2000, b"\x03\x00"), (0x2002, b"\x02" + bytes(5)), (0x1006, b"\x42\x00"),
    ]
    with pytest.raises(ValueError, match="repeated visits"):
        capture.build_declared_input(plan)


@pytest.mark.parametrize("signed", [False, True])
def test_observe_guarded_table_in_caller_and_callee(tmp_path, signed):
    """Use the final native inventory and deduplicate an existing observation."""
    prefix = bytes.fromhex("83fb02" + ("7d" if signed else "73") + "09d1e32effa7")
    arm = len(prefix) + 2
    data = prefix + bytes([arm + 3, 0, 0xc3, 0xc3, 0xc3, arm, 0, arm + 1, 0])
    main = capture.EntryExtent("main", len(data), len(data) + 1)
    callee = capture.EntryExtent("callee_0", 0, len(data))
    plan = capture.CapturePlan(tmp_path / "sample.exe", tmp_path, "SAMPLE", main, (callee,))
    spans = capture.guarded_table_spans(plan, data + b"\xc3", 0x1000, 0x100)
    if signed:
        assert spans == ()
        return
    assert spans == (capture.DataSpan("main", arm + 3, 4), capture.DataSpan("callee_0", arm + 3, 4))
    from dataclasses import replace

    repeated = replace(plan, data_spans=spans)
    assert capture.guarded_table_spans(repeated, data + b"\xc3", 0x1000, 0x100) == ()
    assert capture.guarded_table_spans(plan, data + b"\xc3", 0x1000, 0x102) == ()


@pytest.mark.parametrize("bad", [True, -1, 1 << 32, "0", None])
def test_entry_capture_refuses_invalid_register_before_truncation(bad):
    record = {
        "registers": dict.fromkeys(("eax", "ebx", "ecx", "edx", "esp", "ebp", "esi", "edi"), 0),
        "segments": dict.fromkeys(("ss", "ds", "es", "fs", "gs"), 0),
    }
    record["registers"]["esp"] = bad
    with pytest.raises(ValueError, match=r"registers\.esp"):
        capture._entry_registers(record)
