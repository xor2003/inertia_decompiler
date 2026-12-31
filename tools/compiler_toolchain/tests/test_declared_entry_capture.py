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
